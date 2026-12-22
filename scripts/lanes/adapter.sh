#!/usr/bin/env bash
# adapter claim lane — RTSP capture driver behaviour against loopback servers.
#
# These suites stand up their own TCP listeners, so they exercise the adapter without registered
# hardware; QL-ADAPTER-001's hardware half is separate and still needs the units.
#
# Serializing test threads (default 2) prevents APFS F_FULLFSYNC disk-barrier contention from
# starving 5-second loopback capture deadlines on macOS while exercising every test in full.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi
THREADS="${FSS_ADAPTER_TEST_THREADS:-2}"
"${RUN[@]}" cargo --offline test --locked -q -p fss-reference \
  --test vit_019_clock_witness_e2e \
  --test vit_022_recorder_retrieval \
  -- --test-threads="$THREADS"
"${RUN[@]}" cargo --offline test --locked -q -p fss-cli \
  --test capture_rtsp_cli \
  --test capture_rtsp_duration_cli \
  --test capture_rtsp_index_cli \
  --test capture_rtsp_interruption_cli \
  --test capture_rtsp_interruption_reconnect_cli \
  --test capture_rtsp_keepalive_cli \
  --test capture_rtsp_progress_cli \
  --test vit_007_digest_macos_e2e \
  -- --test-threads="$THREADS"
