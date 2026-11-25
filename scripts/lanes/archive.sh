#!/usr/bin/env bash
# QL-ARCHIVE-001 (archive half) — multipart idempotency/reconciliation & archive process contracts.
#
# Runs both the fss-object multipart/uploader/journal/recovery contract suites (FSS-063/FSS-064)
# and the cold-process fss-archive CLI contracts over on-disk state: no external provider is
# contacted. Individual Linux-specific journal files gate themselves with `cfg(target_os = "linux")`
# so the lane stays portable across native hosts.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

"${RUN[@]}" cargo --offline test -q -p fss-object \
  --test multipart_family \
  --test uploader_family \
  --test durable_upload_contract \
  --test recovered_upload_authority \
  --test upload_journal_namespace \
  --test incident_retrieval_contract \
  --test restore_fault_matrix_contract

# SLO-INGEST-001 (`fss-x4a.30.56`, GATE-040) zero-loss acknowledged segment durability contract:
"${RUN[@]}" cargo --offline test -q -p fss-ledger \
  --test slo_ingest_001_qualification_contract

# SLO-ARCHIVE-001 (`fss-x4a.30.65`, GATE-040) archive restore availability & fault-conditioned contract:
"${RUN[@]}" cargo --offline test -q -p fss-publication \
  --test slo_archive_001_qualification_contract

"${RUN[@]}" cargo --offline test -q -p fss-cli \
  --test archive_operator_process \
  --test archive_pin_process \
  --test archive_replay_process \
  --test archive_upload_journal_cli \
  --test archive_work_process \
  --test upload_inspect_cli_contract
