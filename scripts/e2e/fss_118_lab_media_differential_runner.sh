#!/usr/bin/env bash
# FSS-118 (fss-x4a.12.17): Sealed FFmpeg/ffprobe lab-only media differential runner E2E.
# Exercises:
#   1. Full unit/fault/adversarial test suite (tests/test_fss_118_lab_media_differential_runner.py)
#   2. Live sealed FFmpeg/ffprobe differential smoke run across H.264, H.265, MJPEG,
#      intentional_unsupported negative streams, malformed error-agreement probes, and
#      production-absence cross-checks with root-last 6-file bundle publication.
#   3. Standalone offline bundle verification (verify-bundle).
#   4. Fail-closed negative controls: unauthorized refusal (exit 1) and honest missing-oracle
#      unexercised/oracle_unavailable refusal (exit 2).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/fss_118_lab_media_differential_runner.sh"
e2e_init "fss_118_lab_media_differential_runner" "fss-x4a.12.17" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/fss_118_bundle"
mkdir -p "$BUNDLE_DIR"

e2e_step "unit_and_fault_campaign" \
    python3 -m unittest -v tests/test_fss_118_lab_media_differential_runner.py
e2e_expect_exit "unit_and_fault_campaign" 0

e2e_step "live_sealed_three_codec_differential_smoke" \
    python3 scripts/lab_media_differential_runner.py run \
        --lab-authority "e2e-qual-fss118-sealed-lab" \
        --scope smoke \
        --codecs h264,h265,mjpeg \
        --generation 118 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "live_sealed_three_codec_differential_smoke" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/lab_media_differential_runner.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_step "negative_control_unauthorized_and_missing_oracle" \
    python3 -c '
import json, subprocess, sys

r1 = subprocess.run(
    [sys.executable, "scripts/lab_media_differential_runner.py", "run", "--lab-authority", ""],
    capture_output=True, text=True, check=False,
)
assert r1.returncode == 1, f"expected exit 1, got {r1.returncode}"
d1 = json.loads(r1.stdout)
assert d1["errorCode"] == "ERR-LAB-MEDIA-UNAUTHORIZED-001", d1

r2 = subprocess.run(
    [sys.executable, "scripts/lab_media_differential_runner.py", "run",
     "--lab-authority", "e2e-missing-check", "--ffmpeg-bin", "/nonexistent/ffmpeg"],
    capture_output=True, text=True, check=False,
)
assert r2.returncode == 2, f"expected exit 2, got {r2.returncode}"
d2 = json.loads(r2.stdout)
assert d2["verdict"] == "unexercised" and d2["terminalState"] == "oracle_unavailable", d2
print("negative_controls=ok unauthorized=exit1 oracle_unavailable=exit2")
'
e2e_expect_exit "negative_control_unauthorized_and_missing_oracle" 0

e2e_summary
