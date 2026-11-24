#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_046_profile_m_analytics" "fss-x4a.11.4" "$@"
e2e_cargo_test "fss-reference" "fss_046_profile_m_analytics"
e2e_summary
