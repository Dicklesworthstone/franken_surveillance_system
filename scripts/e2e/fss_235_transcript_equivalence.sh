#!/usr/bin/env bash
# FSS-235 (fss-x4a.24.35): Direct Rust API, CLI binary (fss), and MCP stdio server (fss-mcp)
# cross-surface transcript-equivalence E2E suite (bit-exact shared-root read-only + fault parity,
# stateful 11-step cognitive lifecycle, and 12-step NS-9 lost-ACK zero-resend reconciliation).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_235_transcript_equivalence.sh"
e2e_init "fss_235_transcript_equivalence" "fss-x4a.24.35" "$@"

e2e_cargo_test "fss-cli" "fss_235_transcript_equivalence"
e2e_summary
