#!/usr/bin/env bash
# FSS-057 (fss-x4a.12.6): Live preview bounded fan-out e2e.
# Runs the fss-reference fss_057_live_preview_fanout suite (multi-client bounded fan-out across
# AVC/HEVC/MJPEG profiles, root-last Staged->PublishedVisible isolation, zero-copy borrowed slices,
# slow-consumer explicit DiscontinuityGap + mid-fragment PartialFragmentEvicted fail-closed,
# differential ring-cursor oracle, FSS-121 pressure thinning & Rung 6 Incident priority, INV-008
# audio hard-off, generation-pinned SurfaceLeaseRef anti-spoofing, unacked-byte indeterminate
# conservation, crash/restart checkpoint parity, cancellation drain, and permanent quarantine)
# through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_057_live_preview_fanout.sh"
e2e_init "fss_057_live_preview_fanout" "fss-x4a.12.6" "$@"
export FSS_EXPECTED_ROSTER="fss_057_multi_client_bounded_fanout_and_slow_consumer_isolation,fss_057_pressure_ladder_shedding_and_incident_priority,fss_057_faults_audio_off_stale_surface_tamper_indeterminate_cancel_crash_restart"
e2e_cargo_test "fss-reference" "fss_057_live_preview_fanout"
e2e_summary
