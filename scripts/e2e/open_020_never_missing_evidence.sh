#!/usr/bin/env bash
# OPEN-020 (fss-x4a.4.20): Bounded research experiment translating measured exposure into exact
# Clopper-Pearson upper miss-probability bounds, worst-stratum counterexamples, correlation
# design-effect penalties, prohibited wording lint, and a review-only ADR/learning proposal.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_020_never_missing_evidence.sh"
e2e_init "open_020_never_missing_evidence" "fss-x4a.4.20" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_020_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_statistical_open_020_suite" \
    python3 -m unittest -v tests/test_open_020_never_missing_evidence.py
e2e_expect_exit "unit_and_statistical_open_020_suite_exit" 0

e2e_step "live_open_020_experiment_and_bundle_publish" \
    python3 scripts/open_020_never_missing_evidence_experiment.py run \
        --authority "e2e-open-020" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_020_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_020_never_missing_evidence_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_prohibited_wording_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_020_never_missing_evidence_experiment.py run --authority "e2e-neg" --check-wording "100% detection guaranteed on every camera" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_020_never_missing_evidence_experiment.py run --authority "e2e-neg" --check-wording "FSS never misses any threat" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_020_never_missing_evidence_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_020_negative_controls=ok"
'
e2e_expect_exit "negative_controls_prohibited_wording_and_unauthorized_exit" 0

e2e_summary
