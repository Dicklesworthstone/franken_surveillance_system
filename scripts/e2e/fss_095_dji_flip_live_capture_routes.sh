#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_095_dji_flip_live_capture_routes" "fss-x4a.22.2" "$@"
e2e_cargo_test "fss-twin" "fss_095_dji_flip_live_capture_routes"
e2e_summary
