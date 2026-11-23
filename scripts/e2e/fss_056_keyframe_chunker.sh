#!/usr/bin/env bash
# FSS-056 (fss-x4a.12.5): Pure-Rust keyframe-aware AVC/HEVC streaming chunker e2e.
# Runs the full fss-container keyframe-chunker -> AvcMuxer/HevcMuxer -> AvcMp4 demux round-trip,
# determinism, pre-keyframe omission, timeline-gap, stale-generation, cancellation, GOP-budget
# pressure, and quarantine contract suite through the standard structured JSON-lines harness.
# Every scenario emits a CAPLOG line only after all assertions pass; FSS_EXPECTED_ROSTER enforces
# that zero scenarios can be silently skipped.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_056_keyframe_chunker.sh"
e2e_init "fss_056_keyframe_chunker" "fss-x4a.12.5" "$@"
export FSS_EXPECTED_ROSTER="avc_idr_coalesce_mp4_roundtrip,avc_high_b_picture_determinism,hevc_closed_gop_mp4_roundtrip,leading_non_keyframe_policy,timeline_gap_cut_and_mid_gop_refusal,stale_generation_cancel_pressure_quarantine"
e2e_cargo_test "fss-container" "keyframe_chunker_contract"
e2e_summary
