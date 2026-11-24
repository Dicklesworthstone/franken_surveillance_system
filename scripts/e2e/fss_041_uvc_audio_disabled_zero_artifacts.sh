#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_041_uvc_audio_disabled_zero_artifacts" "fss-x4a.10.4" "$@"
e2e_cargo_test "fss-reference" "fss_041_uvc_audio_disabled_zero_artifacts"
e2e_summary
