#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_050_ptz_prepare_commit_leases" "fss-x4a.11.8" "$@"
e2e_cargo_test "fss-reference" "fss_050_ptz_prepare_commit_leases"
e2e_summary
