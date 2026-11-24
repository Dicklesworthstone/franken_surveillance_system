#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "risk_003_camera_timestamp_instability" "fss-x4a.3.3" "$@"
e2e_cargo_test "fss-core" "risk_003_camera_timestamp_instability"
e2e_summary
