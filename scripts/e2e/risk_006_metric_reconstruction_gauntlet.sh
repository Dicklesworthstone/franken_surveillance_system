#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "risk_006_metric_reconstruction_gauntlet" "fss-x4a.3.6" "$@"
e2e_cargo_test "fss-twin" "risk_006_metric_reconstruction_gauntlet"
e2e_summary
