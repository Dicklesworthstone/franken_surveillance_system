#!/usr/bin/env bash
# OPEN-001 (fss-x4a.4.1): Bounded research experiment executing a deterministic Pareto sweep
# over Stage 0 activity+sentinel gating, Stage 1 detector tiers, and Stage 2 temporal/ROI
# corroboration grounded in live `architecture/operation_cost_registry.toml` vectors.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_001_cascade_pareto.sh"
e2e_init "open_001_cascade_pareto" "fss-x4a.4.1" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_001_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_pareto_open_001_suite" \
    python3 -m unittest -v tests/test_open_001_cascade_pareto.py
e2e_expect_exit "unit_and_pareto_open_001_suite_exit" 0

e2e_step "live_open_001_pareto_experiment_and_bundle_publish" \
    python3 scripts/open_001_cascade_pareto_experiment.py run \
        --authority "e2e-open-001" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_001_pareto_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_001_cascade_pareto_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_split_leakage_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_001_cascade_pareto_experiment.py run --authority "e2e-neg" --inject-split-leakage --surface cli >/dev/null && exit 1 || true
python3 scripts/open_001_cascade_pareto_experiment.py run --authority "e2e-neg" --generation "fss-open-001:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_001_cascade_pareto_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_001_negative_controls=ok"
'
e2e_expect_exit "negative_controls_split_leakage_latest_and_unauthorized_exit" 0

e2e_summary
