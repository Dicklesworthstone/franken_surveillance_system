#!/usr/bin/env bash
# FSS-051 (fss-x4a.11.9): ONVIF + RTSP SHA-256 protocol fixture corpus integrity,
# zero-secret privacy hygiene, and real wire-parser conformance E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_051_protocol_fixture_corpus.sh"
e2e_init "fss_051_protocol_fixture_corpus" "fss-x4a.11.9" "$@"

e2e_cargo_test "fss-reference" "fss_051_protocol_fixture_corpus"
e2e_summary
