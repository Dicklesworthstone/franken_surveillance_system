#!/usr/bin/env bash
# OPEN-017 (fss-x4a.4.17): Bounded research experiment benchmarking token budgets vs decision
# correctness, evidence correctness, contradiction retention, and safety-warning retention.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_017_compact_explanation.sh"
e2e_init "open_017_compact_explanation" "fss-x4a.4.17" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_017_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_benchmark_open_017_suite" \
    python3 -m unittest -v tests/test_open_017_compact_explanation.py
e2e_expect_exit "unit_and_benchmark_open_017_suite_exit" 0

e2e_step "live_open_017_experiment_and_bundle_publish" \
    python3 scripts/open_017_compact_explanation_experiment.py run \
        --authority "e2e-open-017" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_017_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_017_compact_explanation_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_silent_drop_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_017_compact_explanation_experiment.py run --authority "e2e-neg" --inject-silent-contradiction-drop --surface cli >/dev/null && exit 1 || true
python3 scripts/open_017_compact_explanation_experiment.py run --authority "e2e-neg" --generation "fss-open-017:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_017_compact_explanation_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_017_negative_controls=ok"
'
e2e_expect_exit "negative_controls_silent_drop_latest_and_unauthorized_exit" 0

e2e_summary
