#!/usr/bin/env bash
# Canonical TEST-E2E-HARNESS-001 runner for OPEN-003 (fss-x4a.4.3).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/e2e/lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/open_003_geometry_representation_security.sh"
e2e_init "open_003_geometry_representation_security" "fss-x4a.4.3" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR:-/tmp/fss_e2e_list_dryrun}/open_003_bundle"

e2e_step "unit_and_geometry_open_003_suite" \
  python3 -m unittest -v tests/test_open_003_geometry_representation_security.py
e2e_expect_exit "unit_and_geometry_open_003_suite_exit" 0

e2e_step "live_open_003_experiment_and_bundle_publish" \
  python3 scripts/open_003_geometry_representation_security_experiment.py run \
    --authority "e2e-open-003" \
    --bundle-dir "$BUNDLE_DIR" \
    --surface cli
e2e_expect_exit "live_open_003_experiment_and_bundle_publish_exit" 0

e2e_step "offline_verify_bundle" \
  python3 scripts/open_003_geometry_representation_security_experiment.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle_exit" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_controls_visual_proxy_latest_and_unauthorized" bash -c '
set -euo pipefail
python3 scripts/open_003_geometry_representation_security_experiment.py run --authority "e2e-neg" --inject-visual-psnr-only-selection --surface cli >/dev/null && exit 1 || true
python3 scripts/open_003_geometry_representation_security_experiment.py run --authority "e2e-neg" --generation "fss-open-003:latest" --surface cli >/dev/null && exit 1 || true
python3 scripts/open_003_geometry_representation_security_experiment.py run --authority "" --surface cli >/dev/null && exit 1 || true
echo "open_003_negative_controls=ok"
'
e2e_expect_exit "negative_controls_visual_proxy_latest_and_unauthorized_exit" 0

e2e_summary
