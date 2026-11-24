#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_097_sensor_localization_digital_twin" "fss-x4a.18.3" "$@"
e2e_cargo_test "fss-twin" "fss_097_sensor_localization_digital_twin"
e2e_summary
