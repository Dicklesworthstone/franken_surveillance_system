#!/usr/bin/env bash
# Shared native and presentation checks; no hidden workflow-only test logic.
set -euo pipefail
cd "$(dirname "$0")/.."
node --test tests/test_dashboard_model.mjs tests/test_spatial_model.mjs tests/test_observatory_model.mjs
unset FSS_MULTICALL_ARGV0
work="$(mktemp -d "${TMPDIR:-/tmp}/fss-dashboard.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cargo +nightly-2026-12-07 test --locked --offline -p fss-cli --bin fss legacy_bins::fss_dashboard::
cargo +nightly-2026-12-07 test --locked --offline -p fss-cli --test dashboard_cli
rustup run nightly-2026-12-07 python3 -B scripts/package_cli.py --build debug "$work/bin" --alias fss-dashboard --alias fss-file
python3 -B tests/test_dashboard_http.py --binary "$work/bin/fss-dashboard"
python3 -B tests/test_dashboard_spatial_http.py --binary "$work/bin/fss-dashboard" --importer "$work/bin/fss-file"
