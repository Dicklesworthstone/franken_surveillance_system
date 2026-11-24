#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_096_lab_reconstruction_backend" "fss-x4a.18.2" "$@"
e2e_cargo_test "fss-twin" "fss_096_lab_reconstruction_backend"
e2e_summary
