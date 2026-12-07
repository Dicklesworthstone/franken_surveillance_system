#!/usr/bin/env bash
# FSS-125 (`fss-x4a.12.24`, `TEST-MEDIA-MALFORMED-001`) E2E verification: malformed
# compressed-stream adversarial corpus, deterministic delta-debugging (Zeller ddmin) minimizer,
# canonical reproducer receipts, and cross-crate malformed-media gauntlets:
#   1. All 3 pure-Rust codec adversarial corpus & ddmin minimizer suites (fss-codec-h264,
#      fss-codec-h265, fss-codec-mjpeg) in one bounded rch build/test invocation, asserting all
#      6 CAPLOG steps pass with exact expected==observed parity.
#   2. fss-container minimizer contract and demux_malformed_gauntlet suites.
#   3. Python corpus integrity, 1-minimal ddmin proofs, fault/refusal/tamper unit suite.
#   4. Corpus audit + 6-file root-last proof-bundle publication + standalone offline verify-bundle.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

_E2E_SCRIPT_PATH="scripts/e2e/fss_125_malformed_corpus_minimizer.sh"
e2e_init "fss_125_malformed_corpus_minimizer" "fss-x4a.12.24" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

BUNDLE_DIR="${_E2E_RUN_DIR:-}/fss_125_bundle"
RUST_OUT="${_E2E_RUN_DIR:-}/rust_3codec_test.out"
if [[ "${_E2E_LIST:-0}" -eq 0 ]]; then
    mkdir -p "$BUNDLE_DIR"
fi

e2e_step "pure_rust_three_codec_corpus_and_ddmin_tests" -- \
    bash -c '
set -euo pipefail
rust_out="$1"
repo_root="$2"
cd "$repo_root"
JOBS=1
if [[ "${FSS_E2E_CARGO_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
    JOBS="$FSS_E2E_CARGO_JOBS"
elif [[ "${CARGO_BUILD_JOBS:-}" =~ ^[1-9][0-9]*$ ]]; then
    JOBS="$CARGO_BUILD_JOBS"
fi
RCH_REQUIRE_REMOTE=1 \
RCH_MAX_REMOTE_ATTEMPTS="${RCH_MAX_REMOTE_ATTEMPTS:-8}" \
RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-1}" \
RCH_TEST_SLOTS="${RCH_TEST_SLOTS:-1}" \
    rch exec -- cargo test -j "$JOBS" \
    -p fss-codec-h264 -p fss-codec-h265 -p fss-codec-mjpeg \
    --test fss_125_adversarial_corpus_minimizer \
    --locked --offline -- --nocapture 2>&1 | tee "$rust_out"
python3 - "$rust_out" <<'\''PY'\''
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
' _ "$RUST_OUT" "$ROOT"
e2e_expect_exit "pure_rust_three_codec_corpus_and_ddmin_tests" 0

e2e_step "fss_125_malformed_corpus_minimizer_contract" -- \
    env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
    "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-container --test fss_125_malformed_corpus_minimizer_contract -- --nocapture
e2e_expect_exit "fss_125_malformed_corpus_minimizer_contract" 0

e2e_step "fss_125_demux_malformed_gauntlet" -- \
    env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
    "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-container --test demux_malformed_gauntlet
e2e_expect_exit "fss_125_demux_malformed_gauntlet" 0

e2e_step "python_corpus_and_ddmin_unit_suite" -- \
    python3 -m unittest -v tests/test_fss_125_malformed_corpus_minimizer.py
e2e_expect_exit "python_corpus_and_ddmin_unit_suite" 0

e2e_step "corpus_audit_and_root_last_bundle_publish" -- \
    python3 "$ROOT/scripts/malformed_media_corpus_minimizer.py" audit \
        --authority "e2e-qual-fss125-corpus" \
        --generation 125 \
        --bundle-dir "$BUNDLE_DIR" \
        --surface cli
e2e_expect_exit "corpus_audit_and_root_last_bundle_publish" 0

e2e_step "offline_verify_bundle" -- \
    python3 "$ROOT/scripts/malformed_media_corpus_minimizer.py" verify-bundle "$BUNDLE_DIR"
e2e_expect_exit "offline_verify_bundle" 0
e2e_expect_json_field "published_bundle_verdict_pass" "$BUNDLE_DIR/manifest.json" ".verdict" '"pass"'

e2e_summary
