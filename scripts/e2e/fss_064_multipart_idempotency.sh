#!/usr/bin/env bash
# FSS-064 (fss-x4a.13.4): Multipart idempotency, write-ahead journal, and reconciliation e2e.
# Runs the deterministic multipart protocol, authority-owned uploader, cold-crash durable upload,
# recovered authority narrowing, namespace-bound file journal, and cold-process fss-archive
# upload-inspect CLI contracts through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_064_multipart_idempotency.sh"
e2e_init "fss_064_multipart_idempotency" "fss-x4a.13.4" "$@"
e2e_cargo_test "fss-object" "multipart_family"
e2e_cargo_test "fss-object" "uploader_family"
e2e_cargo_test "fss-object" "durable_upload_contract"
e2e_cargo_test "fss-object" "recovered_upload_authority"
e2e_cargo_test "fss-object" "upload_journal_namespace"
e2e_cargo_test "fss-cli" "archive_upload_journal_cli"
e2e_cargo_test "fss-cli" "upload_inspect_cli_contract"
e2e_summary
