#!/usr/bin/env bash
# QL-MEDIA-001 — media probe lane (FSS-053).
#
# The probe is a contract on *exit status* and bounded diagnostic output, so the lane drives the
# real binary instead of only calling the library: a lane that passes without executing the shipped
# path proves nothing.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

# Reuse an explicit or already-built binary if present: the lane is about behaviour, and rebuilds
# are the slowest thing in it (a flaky build queue must not read as a probe failure).
BIN=""
if [[ -n "${FSS_PROBE_BIN:-}" && -x "$FSS_PROBE_BIN" ]]; then
  BIN="$FSS_PROBE_BIN"
else
  HOST="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p')"
  TARGET_BASE="${CARGO_TARGET_DIR:-target}"
  for candidate in \
    "${TARGET_BASE}/${HOST}/debug/fss-probe" \
    "${TARGET_BASE}/debug/fss-probe" \
    "target/${HOST}/debug/fss-probe" \
    target/*/debug/fss-probe \
    target/debug/fss-probe; do
    [[ -x "$candidate" ]] && { BIN="$candidate"; break; }
  done
fi
if [[ -z "$BIN" ]]; then
  BIN="$("${RUN[@]}" cargo --offline build -q --message-format=json -p fss-cli --bin fss-probe \
    | python3 -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "fss-probe":
        print(m["executable"])')"
fi
[[ -x "$BIN" ]] || { printf 'fss-probe is neither built nor buildable\n' >&2; exit 1; }

assert_contains() {
  local label="$1" output="$2" needle="$3"
  if [[ "$output" != *"$needle"* ]]; then
    printf 'probe %s: output missing %q\nactual: %s\n' "$label" "$needle" "$output" >&2
    exit 1
  fi
}

check() { # check <expected-exit> <label> <printf-format> [expected-substring...]
  local want="$1" label="$2" fixture="$3"
  shift 3
  local got=0 output=""
  output="$(printf "$fixture" | "$BIN" --bytes 16 2>&1)" || got=$?
  if [[ "$got" != "$want" ]]; then
    printf 'probe %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2
    exit 1
  fi
  for needle in "$@"; do
    assert_contains "$label" "$output" "$needle"
  done
  printf 'probe %s: exit %s\n' "$label" "$got"
}

checkp() { # checkp <expected-exit> <label> <printf-format> [expected-substring...]
  local want="$1" label="$2" fixture="$3"
  shift 3
  local got=0 output=""
  output="$(printf "$fixture" | "$BIN" --parameters --bytes 16 2>&1)" || got=$?
  if [[ "$got" != "$want" ]]; then
    printf 'parameters %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2
    exit 1
  fi
  for needle in "$@"; do
    assert_contains "$label" "$output" "$needle"
  done
  printf 'parameters %s: exit %s\n' "$label" "$got"
}

check_file() { # check_file <expected-exit> <label> <fixture-path> -- <cli-args...> -- <expected-substrings...>
  local want="$1" label="$2" path="$3"
  shift 3
  [[ -r "$path" ]] || { printf 'probe %s: missing fixture %s\n' "$label" "$path" >&2; exit 1; }
  local cli_args=()
  local needles=()
  local mode="args"
  for arg in "$@"; do
    if [[ "$arg" == "--" ]]; then
      if [[ "$mode" == "args" ]]; then
        mode="needles"
      fi
      continue
    fi
    if [[ "$mode" == "args" ]]; then
      cli_args+=("$arg")
    else
      needles+=("$arg")
    fi
  done
  local got=0 output=""
  output="$("$BIN" ${cli_args[@]+"${cli_args[@]}"} < "$path" 2>&1)" || got=$?
  if [[ "$got" != "$want" ]]; then
    printf 'probe %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2
    exit 1
  fi
  for needle in ${needles[@]+"${needles[@]}"}; do
    assert_contains "$label" "$output" "$needle"
  done
  printf 'probe %s: exit %s\n' "$label" "$got"
}

# Family identification and typed refusals
check 0 matroska            '\x1a\x45\xdf\xa3matroska' 'container=matroska' 'media=video'
check 0 isobmff-brand       '\x00\x00\x00\x18ftypavc1' 'container=iso-bmff' 'brand=avc1'
check 0 jpeg                '\xff\xd8\xff\xe0ACameraX' 'container=jpeg' 'media=image'
check 10 short-head         'FLV' 'insufficient needed=12'
check 11 unknown            'RIFFxxxxWAVE' 'unsupported'
check 12 contradictory-head '\x00\x00\x01\x67ftypisom' 'contradictory'
checkp 10 parameters-short  '\x00\x00\x00\x01\x67' 'insufficient'

# MPEG-TS sync-byte window and insufficient-budget refusal
check_file 0 mpeg-ts-family      crates/fss-container/tests/fixtures/avc_i64.ts -- 'container=mpeg-ts' 'media=video'
check_file 10 mpeg-ts-short-budget crates/fss-container/tests/fixtures/avc_i64.ts --bytes 32 -- 'insufficient needed=189'

# Positive --parameters checks across checked-in Annex-B, MP4, and Matroska fixtures
check_file 0 annex-b-avc-params  crates/fss-packet/tests/fixtures/avc/baseline.264 --parameters -- 'container=annex-b' 'codec=h264' 'scope=configuration-prefix' 'coded_width=160' 'coded_height=128'
check_file 0 mp4-avc-params      crates/fss-container/tests/fixtures/fragmented_av.mp4 --parameters -- 'container=iso-bmff' 'codec=h264' 'scope=configuration-prefix' 'track_id=1' 'inspected_bytes=1214'
check_file 0 mp4-hevc-params     crates/fss-container/tests/fixtures/hevc_fragmented_av.mp4 --parameters -- 'container=iso-bmff' 'codec=h265' 'scope=configuration-prefix' 'track_id=1' 'bit_depth=8'
check_file 0 mkv-avc-params      crates/fss-container/tests/fixtures/avc_av.mkv --parameters -- 'container=matroska' 'codec=h264' 'scope=configuration-prefix' 'track_number=1'
check_file 0 mkv-live-params     crates/fss-container/tests/fixtures/avc_live.mkv --parameters -- 'container=matroska' 'codec=h264' 'scope=configuration-prefix' 'track_number=1'
check_file 0 mkv-hevc-params     crates/fss-container/tests/fixtures/hevc_av.mkv --parameters -- 'container=matroska' 'codec=h265' 'scope=configuration-prefix' 'track_number=1'

# Boundary/limit exhaustion and invalid-argument fail-closed checks
check_file 14 mp4-byte-limit     crates/fss-container/tests/fixtures/fragmented_av.mp4 --parameters --bytes 1213 -- 'limited'
check_file 14 annex-b-unit-limit crates/fss-packet/tests/fixtures/avc/baseline.264 --parameters --units 1 -- 'limited'
check_file 2 bad-bytes-zero      crates/fss-container/tests/fixtures/fragmented_av.mp4 --bytes 0 -- 'error:'
check_file 2 bad-units-no-params crates/fss-container/tests/fixtures/fragmented_av.mp4 --units 2 -- 'error:'

# Pure-Rust H.264/H.265/MJPEG decode & JPEG rendition encoder contracts (FSS-124, FSS-125, FSS-055, FSS-115; zero-socket in-memory suites safe under unshare -n):
"${RUN[@]}" cargo --offline test -q -p fss-codec-h264 \
  --test access_unit_boundary \
  --test bounded_decode_engine_contract \
  --test decode_conformance \
  --test decode_timestamp_differential_oracle \
  --test fss_124_h264_admitted_profile_subset \
  --test fss_125_adversarial_corpus_minimizer \
  --test hostile_input \
  --test malformed_media_gauntlet \
  --test poc_type1 \
  --test poc_type1_rtp \
  --test real_stream_contract
"${RUN[@]}" cargo --offline test -q -p fss-codec-h265 \
  --test access_unit_boundary \
  --test bounded_decode_engine_contract \
  --test decode_conformance \
  --test decode_timestamp_differential_oracle \
  --test dependent_rasl \
  --test dependent_segments \
  --test fss_125_adversarial_corpus_minimizer \
  --test hostile_input \
  --test malformed_media_gauntlet \
  --test tiles
"${RUN[@]}" cargo --offline test -q -p fss-codec-mjpeg \
  --test bounded_mjpeg_vertical_slice_contract \
  --test decode_probe_contract \
  --test fss_125_adversarial_corpus_minimizer \
  --test http_contract \
  --test http_mjpeg_contract \
  --test jpeg_contract \
  --test malformed_media_gauntlet \
  --test multipart_contract \
  --test progressive_contract \
  --test rgb_contract \
  --test rtp_jpeg_decode \
  --test stream_contract
"${RUN[@]}" cargo --offline test -q -p fss-codec-jpeg-encode \
  --test encode_contract \
  --test file_jpeg_range_contract \
  --test frame_window_contract \
  --test fss_055_encode_rendition \
  --test mjpeg_stream_contract
"${RUN[@]}" cargo --offline test -q -p fss-container \
  --test avc_mux_contract \
  --test demux_malformed_gauntlet \
  --test flv_avc_mux_contract \
  --test fmp4_cmaf_roundtrip_contract \
  --test gray_matroska_stream_contract \
  --test hevc_remux_contract \
  --test implicit_fragment_contract \
  --test inband_mp4 \
  --test keyframe_chunker_contract \
  --test malformed_media_gauntlet \
  --test matroska_gray_contract \
  --test mixed_mp4 \
  --test movie_output_contract \
  --test movie_timing_contract \
  --test native_sample_boundary \
  --test pinned_recording_contract \
  --test probe_malformed_gauntlet \
  --test rtsp_movie_timeline_contract \
  --test timed_matroska_gray_contract \
  --test unifi_recorded_mp4_contract
# Pure-Rust sans-IO RTP/AVC/HEVC/FLV/NTP/ONVIF/UniFi packet & framing contracts (27 zero-socket suites safe under unshare -n):
"${RUN[@]}" cargo --offline test -q -p fss-packet \
  --test access_unit_family \
  --test avc_assembly_contract \
  --test avc_receiver_contract \
  --test avc_syntax_contract \
  --test extended_flv_aac_adts_contract \
  --test extended_flv_aac_clock_contract \
  --test extended_flv_aac_contract \
  --test extended_flv_aac_track_contract \
  --test extended_flv_avc_contract \
  --test extended_flv_contract \
  --test extended_flv_metadata_contract \
  --test extended_flv_stream_contract \
  --test extended_flv_track_contract \
  --test h264_contract \
  --test h265_access_unit_family \
  --test h265_contract \
  --test h265_receiver_contract \
  --test hevc_assembly_contract \
  --test hevc_configuration_contract \
  --test ntp_contract \
  --test onvif_replay_contract \
  --test receiver_contract \
  --test reorder_contract \
  --test scope_contract \
  --test sequence_evidence_family \
  --test time_family \
  --test unifi_discovery_contract
