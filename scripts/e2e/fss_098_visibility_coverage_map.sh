#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_098_visibility_coverage_map" "fss-x4a.18.4" "$@"
e2e_cargo_test "fss-twin" "fss_098_visibility_coverage_map"
e2e_summary
