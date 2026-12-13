#!/usr/bin/env bash
# Local INV-038 regression. The independent FSS-162 admission run remains separate.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=scripts/e2e/lib.sh
source scripts/e2e/lib.sh
_E2E_SCRIPT_PATH="scripts/e2e/fss_167_capability_expansion.sh"
e2e_init "fss_167_capability_expansion" "fss-x4a.23.17" "$@"

# Missing targets, filtered-out tests and missing proof observations must fail.
run_graph_contract() {
    local target="$1" count="$2" output
    output="$(cargo test --locked --offline -q -p fss-graph-algorithms --test "$target" -- --nocapture --test-threads=1)" || {
        printf '%s\n' "$output"
        return 1
    }
    printf '%s\n' "$output"
    grep -Fq "test result: ok. $count passed; 0 failed; 0 ignored;" <<<"$output" || return 1
    if [[ "$target" == fss_167_capability_expansion ]]; then
        [[ "$(grep -c 'FSS167 search ' <<<"$output")" == 5 ]] || return 1
        grep -Fq 'FSS167 refusals ' <<<"$output"
    fi
}
e2e_step "snapshot_authority" -- run_graph_contract fss_167_capability_expansion 7
e2e_expect_exit "snapshot_authority" 0
e2e_step "search_reference" -- run_graph_contract fss_162_factorized_query_planner_contract 2
e2e_expect_exit "search_reference" 0
e2e_summary
