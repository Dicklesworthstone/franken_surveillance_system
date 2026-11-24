#!/usr/bin/env bash
# FSS-125 (fss-x4a.12.24): Malformed compressed-stream adversarial corpus and minimizer E2E.
# Verifies:
#   1. All 3 pure-Rust codec adversarial corpus & deterministic Zeller ddmin minimizer
#      suites (fss-codec-h264, fss-codec-h265, fss-codec-mjpeg) in one bounded rch build/test
#      invocation, asserting all 6 CAPLOG steps pass with exact expected==observed parity.
#   2. Python corpus integrity, 1-minimal ddmin proofs, fault/refusal/tamper unit suite.
#   3. Corpus audit + 6-file root-last proof-bundle publication + standalone offline verify-bundle.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/fss_125_malformed_corpus_minimizer.sh"
e2e_init "fss_125_malformed_corpus_minimizer" "fss-x4a.12.24" "$@"

BUNDLE_DIR="${_E2E_RUN_DIR}/fss_125_bundle"
RUST_OUT="${_E2E_RUN_DIR}/rust_3codec_test.out"
mkdir -p "$BUNDLE_DIR"

e2e_step "pure_rust_three_codec_corpus_and_ddmin_tests" \
    bash -c '
set -euo pipefail
JOBS="${FSS_E2E_CARGO_JOBS:-1}"
RCH_REQUIRE_REMOTE=1 \
RCH_MAX_REMOTE_ATTEMPTS="${RCH_MAX_REMOTE_ATTEMPTS:-8}" \
RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-1}" \
RCH_TEST_SLOTS="${RCH_TEST_SLOTS:-1}" \
    rch exec -- cargo test -j "$JOBS" \
    -p fss-codec-h264 -p fss-codec-h265 -p fss-codec-mjpeg \
    --test fss_125_adversarial_corpus_minimizer \
    --locked --offline -- --nocapture 2>&1 | tee "'"$RUST_OUT"'"
python3 - "'"$RUST_OUT"'" <<'\''PY'\''
import json, pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
expected_steps = {
    "h264_adversarial_corpus_refused",
    "h264_ddmin_minimizer_contract",
    "h265_adversarial_corpus_refused",
    "h265_ddmin_minimizer_contract",
    "mjpeg_adversarial_corpus_refused",
    "mjpeg_ddmin_minimizer_contract",
}
seen = set()
for line in text.splitlines():
    idx = line.find("CAPLOG {")
    if idx < 0:
        continue
    doc = json.loads(line[idx + len("CAPLOG "):])
    step = doc.get("step")
    if step in expected_steps:
        assert doc.get("verdict") == "pass", f"non-pass CAPLOG: {doc}"
        assert doc.get("expected") == doc.get("observed"), f"mismatch CAPLOG: {doc}"
        seen.add(step)
missing = sorted(expected_steps - seen)
assert not missing, f"missing CAPLOG steps: {missing}"
print(f"verified_rust_caplog_steps={len(seen)}/6")
PY
'
e2e_expect_exit "pure_rust_three_codec_corpus_and_ddmin_tests" 0

e2e_step "python_corpus_and_ddmin_unit_suite" \
    python3 -m unittest -v tests/test_fss_125_malformed_corpus_minimizer.py
e2e_expect_exit "python_corpus_and_ddmin_unit_suite" 0

e2e_step "corpus_audit_and_root_last_bundle_publish" \
    python3 scripts/malformed_media_corpus_minimizer.py audit \
        --authority "e2e-qual-fss125-corpus" \
        --generation 125 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "corpus_audit_and_root_last_bundle_publish" 0

e2e_step "offline_verify_bundle" \
    python3 scripts/malformed_media_corpus_minimizer.py verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_summary
