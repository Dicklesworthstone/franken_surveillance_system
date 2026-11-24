#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_042_uvc_unplug_replug_soak" "fss-x4a.10.5" "$@"
e2e_cargo_test "fss-reference" "fss_042_uvc_unplug_replug_soak"
e2e_summary
