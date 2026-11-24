#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_045_profile_t_media_config" "fss-x4a.11.3" "$@"
e2e_cargo_test "fss-reference" "fss_045_profile_t_media_config"
e2e_summary
