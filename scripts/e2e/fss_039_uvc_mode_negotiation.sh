#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_039_uvc_mode_negotiation" "fss-x4a.10.2" "$@"
e2e_cargo_test "fss-reference" "fss_039_uvc_mode_negotiation"
e2e_summary
