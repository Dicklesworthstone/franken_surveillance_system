#!/usr/bin/env bash
# OPEN-011 (fss-x4a.4.11): Bounded research experiment optimizing archive chunk size across
# storage, Class-A/B requests, incident retrieval, scheduled restore samples, and selective deletion.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_011_archive_chunk_size.sh"
e2e_init "open_011_archive_chunk_size" "fss-x4a.4.11" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_011_bundle"
if [[ -n "${_E2E_RUN_DIR:-}" ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "unit_and_chunk_cost_open_011_suite" \
    python3 -m unittest -v tests/test_open_011_archive_chunk_size.py
e2e_expect_exit "unit_and_chunk_cost_open_011_suite_exit" 0

e2e_step "live_open_011_experiment_and_bundle_publish" \
    python3 scripts/open_011_archive_chunk_size_experiment.py run \
        --authority "e2e-open-011" \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_open_011_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/open_011_archive_chunk_size_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_invalid_chunk_latest_and_unauthorized" \
    bash -c '
set -euo pipefail
python3 scripts/open_011_archive_chunk_size_experiment.py run --authority "e2e-neg" --test-chunk-size-kib 0 --surface cli >/dev/null && exit 1 || true
python3 scripts/open_011_archive_chunk_size_experiment.py run --authority "e2e-neg" --generation "fss-open-011:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_011_archive_chunk_size_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_011_negative_controls=ok"
'
e2e_expect_exit "negative_controls_invalid_chunk_latest_and_unauthorized_exit" 0

e2e_summary
