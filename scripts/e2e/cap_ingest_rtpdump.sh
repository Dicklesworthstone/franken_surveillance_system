#!/usr/bin/env bash
# Recorded RTP file import, reopened ledger capsules and transport fault accounting.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_ingest_rtpdump.sh"
e2e_init "ingest_rtpdump" "fss-2h5zq.28" "$@"

# The native tests emit multiple named CAPLOG observations per Rust test.
# Match selectors against those observations and run their complete source target.
run_native_cases() {
    local target="$1" roster="$2" step
    shift 2
    local -a observations
    IFS=, read -r -a observations <<< "$roster"
    if [[ "$_E2E_LIST" == 1 ]]; then
        printf '%s\n' "$target" "${observations[@]}"
        return 0
    fi
    for step in "$target" "${observations[@]}" "$@"; do
        if _e2e_step_matches_only "$step"; then
            FSS_EXPECTED_ROSTER="$roster" _E2E_ONLY="$target" e2e_cargo_test "fss-reference" "$target"
            return
        fi
    done
}

run_native_cases rtpdump_fixture_contract "clean,loss,reorder,duplicate,ssrc_reset,truncated_last_record,large_gap"
# Both shell checks require the real header-privacy import in this same retained log.
run_native_cases rtpdump_ingest_contract "truncated_record,larger_plen,zero_plen,fragment_gap,header_privacy" header_privacy_log header_privacy_log_exit

check_header_privacy() {
    python3 - "$_E2E_LOG_FILE" <<'PY'
import json
import pathlib
import sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
if "192.0.2.89" in raw:
    sys.exit("recording header endpoint appeared in the retained log")
if not any(row["step"].endswith("header_privacy") and row["verdict"] == "pass"
           for row in map(json.loads, raw.splitlines())):
    sys.exit("the header privacy case did not run")
PY
}
e2e_step header_privacy_log -- check_header_privacy
e2e_expect_exit header_privacy_log_exit 0
e2e_summary
