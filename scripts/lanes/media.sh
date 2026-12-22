#!/usr/bin/env bash
# QL-MEDIA-001 — Reusable local qualification lane: media for platform+codec (`fss-x4a.29.5`).
#
# Exact scope (`architecture/release_qualification.json`, `architecture/local_qualification.toml`):
#   1. probe_and_cli                   — shipped `fss-probe` binary 20-fixture exit/parameter matrix + FSS-053 contracts
#   2. codec_decode_and_encode         — pure-Rust MJPEG/JPEG, H.264/AVC, H.265/HEVC decode & JPEG/MJPEG encode
#   3. container_and_malformed_gauntlet — ISO-BMFF/fMP4/CMAF, Matroska, FLV, AVI, keyframe chunker & malformed gauntlets
#   4. packet_framing_and_time         — zero-socket sans-IO RTP/AVC/HEVC/FLV/NTP/ONVIF/UniFi packet contracts
#   5. tensor_lineage_and_decode_custody — buffer/pool/lineage/pressure/pyramid & reference decode custody/malformed proof
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-MEDIA-001"
LANE_NAME="media"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/media.sh [--list] [--receipt-dir DIR]
                              [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                              [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_MEDIA_RECEIPT_DIR:-${FSS_MEDIA_BUNDLE_DIR:-}}"
VERIFY_TARGET=""
ONLY_STATIC=0
ALLOW_STATIC_ONLY=0
SIMULATE_MISSING_PREREQ=0

while (($#)); do
  case "$1" in
    --list) MODE="list"; shift ;;
    --receipt-dir) RECEIPT_DIR="${2:?missing path after --receipt-dir}"; shift 2 ;;
    --verify-receipt) MODE="verify"; VERIFY_TARGET="${2:?missing path after --verify-receipt}"; shift 2 ;;
    --allow-static-only) ALLOW_STATIC_ONLY=1; shift ;;
    --only-static) ONLY_STATIC=1; shift ;;
    --dry-run-missing-prereq) SIMULATE_MISSING_PREREQ=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'QL-MEDIA-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
  esac
done

if ((SIMULATE_MISSING_PREREQ)); then
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"simulated_missing_prerequisite","guidance":"install_pinned_toolchain_and_retry"}\n' "$LANE_ID" >&2
  exit 5
fi

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  RUN=(rustup run "$TOOLCHAIN")
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
elif [[ "$MODE" != "run" ]] || command -v cargo >/dev/null 2>&1; then
  RUN=()
  CARGO_CMD=(cargo --offline)
else
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"cargo_unavailable","guidance":"provision_pinned_nightly_toolchain"}\n' "$LANE_ID" >&2
  exit 5
fi

STEP_PLAN=()
declare_step() { STEP_PLAN+=("$#" "$@"); }

# 8 ordered steps spanning all 5 registered QL-MEDIA-001 pillars (2 static + 6 compiled Rust/CLI steps).
declare_step "med-01-schema-constitution" "probe_and_cli" python3 scripts/schema_validate.py
declare_step "med-02-semantic-plane-isolation" "probe_and_cli" python3 scripts/semantic_plane_checker.py

declare_step "med-03-fss-probe-binary-and-contracts" "probe_and_cli" \
  run_media_probe_matrix \
    --test fss_053_media_probe_contract

declare_step "med-04-codec-decode-and-encode" "codec_decode_and_encode" \
  run_multi_cargo \
    test --locked -p fss-codec-mjpeg \
      --lib \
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
      --test rtsp_jpeg_contract \
      --test stream_contract \
    :: \
    test --locked -p fss-codec-h264 \
      --lib \
      --test access_unit_boundary \
      --test bounded_decode_engine_contract \
      --test decode_conformance \
      --test decode_timestamp_differential_oracle \
      --test fail_closed_interlaced_422_tests \
      --test fss_124_h264_admitted_profile_subset \
      --test fss_125_adversarial_corpus_minimizer \
      --test hostile_input \
      --test malformed_media_gauntlet \
      --test mv_cbp_gate_tests \
      --test poc_type1 \
      --test poc_type1_rtp \
      --test random_access_recovery \
      --test real_stream_contract \
    :: \
    test --locked -p fss-codec-h265 \
      --lib \
      --test access_unit_boundary \
      --test bounded_decode_engine_contract \
      --test decode_conformance \
      --test decode_timestamp_differential_oracle \
      --test dependent_rasl \
      --test dependent_segments \
      --test fss_125_adversarial_corpus_minimizer \
      --test hostile_input \
      --test main10_simd_oracle_tests \
      --test malformed_media_gauntlet \
      --test mv_cbp_gate_h265_tests \
      --test tiles \
    :: \
    test --locked -p fss-codec-jpeg-encode \
      --lib \
      --test encode_contract \
      --test file_jpeg_range_contract \
      --test frame_window_contract \
      --test fss_055_encode_rendition \
      --test mjpeg_stream_contract

declare_step "med-05-container-and-malformed-gauntlet" "container_and_malformed_gauntlet" \
  "${CARGO_CMD[@]}" test --locked -p fss-container \
    --test avc_mux_contract \
    --test avi_mjpeg_contract \
    --test demux_malformed_gauntlet \
    --test flv_avc_mux_contract \
    --test fmp4_cmaf_roundtrip_contract \
    --test fss_056_keyframe_chunker_contract \
    --test fss_060_decode_timestamp_oracle_contract \
    --test fss_115_fragmented_mp4_cmaf_contract \
    --test fss_125_malformed_corpus_minimizer_contract \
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

declare_step "med-06-packet-framing-and-time" "packet_framing_and_time" \
  "${CARGO_CMD[@]}" test --locked -p fss-packet \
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

declare_step "med-07-tensor-lineage-and-pressure" "tensor_lineage_and_decode_custody" \
  "${CARGO_CMD[@]}" test --locked -p fss-tensor \
    --test fss_057_preview_fanout_contract \
    --test fss_058_buffer_accounting_contract \
    --test fss_119_frame_pool_contract \
    --test fss_120_source_to_tensor_lineage_contract \
    --test fss_121_media_pressure_ladder_contract \
    --test doc_041_media_derivative_receipt_contract \
    --test doc_052_media_delivery_decision_card_contract \
    --test doc_054_frame_pyramid_contract

declare_step "med-08-reference-decode-custody" "tensor_lineage_and_decode_custody" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test decode_jpeg_contract \
    --test decode_receipt_contract \
    --test decode_gap_coverage_contract \
    --test rtpdump_decode_contract \
    --test rtpdump_custody_decode_contract \
    --test test_media_malformed_001_proof_family

visit_steps() {
  local count index=0
  while (($#)); do
    count="$1"
    shift
    if [[ "$MODE" == "list" ]]; then
      printf '%s\t%s\t%s\n' "$LANE_ID" "$2" "$1"
    elif ((ONLY_STATIC == 0 || index < 2)); then
      run_step "${@:1:count}"
    fi
    shift "$count"
    index=$((index + 1))
  done
}

VERIFIER="$ROOT/scripts/lanes/verify_test_lane.py"
if [[ "$MODE" == "list" ]]; then
  visit_steps "${STEP_PLAN[@]}"
  exit 0
elif [[ "$MODE" == "verify" ]]; then
  exec python3 -B "$VERIFIER" "$LANE_NAME" "$VERIFY_TARGET" "$ALLOW_STATIC_ONLY" "${STEP_PLAN[@]}"
fi

cd "$ROOT"
export CARGO_TERM_COLOR=never

run_multi_cargo() {
  local args=() tok
  for tok in "$@"; do
    if [[ "$tok" == "::" ]]; then
      "${CARGO_CMD[@]}" "${args[@]}" || return $?
      args=()
    else
      args+=("$tok")
    fi
  done
  if ((${#args[@]})); then
    "${CARGO_CMD[@]}" "${args[@]}" || return $?
  fi
}

run_media_probe_matrix() {
  (
    unset FSS_MULTICALL_ARGV0
    local work="" BIN=""
    cleanup_probe_work() {
      [[ -z "${work:-}" ]] || rm -rf "$work"
    }
    trap cleanup_probe_work EXIT INT TERM
    if [[ -n "${FSS_PROBE_BIN:-}" ]]; then
      BIN="$FSS_PROBE_BIN"
    else
      work="$(mktemp -d "${TMPDIR:-/tmp}/fss-media.XXXXXX")"
      "${RUN[@]}" python3 -B scripts/package_cli.py --build debug "$work/bin" --alias fss-probe
      BIN="$work/bin/fss-probe"
    fi
    if [[ ! -x "$BIN" ]]; then
      printf 'fss-probe is neither built nor buildable\n' >&2
      exit 1
    fi

    assert_contains() {
      local label="$1" output="$2" needle="$3"
      if [[ "$output" != *"$needle"* ]]; then
        printf 'probe %s: output missing %q\nactual: %s\n' "$label" "$needle" "$output" >&2
        return 1
      fi
    }
    check() {
      local want="$1" label="$2" fixture="$3"; shift 3
      local got=0 output=""
      output="$(printf "$fixture" | "$BIN" --bytes 16 2>&1)" || got=$?
      [[ "$got" == "$want" ]] || { printf 'probe %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2; return 1; }
      for needle in "$@"; do assert_contains "$label" "$output" "$needle" || return 1; done
      printf 'probe %s: exit %s\n' "$label" "$got"
    }
    checkp() {
      local want="$1" label="$2" fixture="$3"; shift 3
      local got=0 output=""
      output="$(printf "$fixture" | "$BIN" --parameters --bytes 16 2>&1)" || got=$?
      [[ "$got" == "$want" ]] || { printf 'parameters %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2; return 1; }
      for needle in "$@"; do assert_contains "$label" "$output" "$needle" || return 1; done
      printf 'parameters %s: exit %s\n' "$label" "$got"
    }
    check_file() {
      local want="$1" label="$2" path="$3"; shift 3
      [[ -r "$path" ]] || { printf 'probe %s: missing fixture %s\n' "$label" "$path" >&2; return 1; }
      local cli_args=() needles=() mode="args"
      for arg in "$@"; do
        if [[ "$arg" == "--" ]]; then [[ "$mode" == "args" ]] && mode="needles"; continue; fi
        if [[ "$mode" == "args" ]]; then cli_args+=("$arg"); else needles+=("$arg"); fi
      done
      local got=0 output=""
      output="$("$BIN" ${cli_args[@]+"${cli_args[@]}"} < "$path" 2>&1)" || got=$?
      [[ "$got" == "$want" ]] || { printf 'probe %s: exit %s, wanted %s\noutput: %s\n' "$label" "$got" "$want" "$output" >&2; return 1; }
      for needle in ${needles[@]+"${needles[@]}"}; do assert_contains "$label" "$output" "$needle" || return 1; done
      printf 'probe %s: exit %s\n' "$label" "$got"
    }

    local rc=0
    check 0 matroska            '\x1a\x45\xdf\xa3matroska' 'container=matroska' 'media=video' || rc=$?
    ((rc == 0)) && check 0 isobmff-brand       '\x00\x00\x00\x18ftypavc1' 'container=iso-bmff' 'brand=avc1' || rc=$?
    ((rc == 0)) && check 0 jpeg                '\xff\xd8\xff\xe0ACameraX' 'container=jpeg' 'media=image' || rc=$?
    ((rc == 0)) && check 10 short-head         'FLV' 'insufficient needed=12' || rc=$?
    ((rc == 0)) && check 11 unknown            'RIFFxxxxWAVE' 'unsupported' || rc=$?
    ((rc == 0)) && check 12 contradictory-head '\x00\x00\x01\x67ftypisom' 'contradictory' || rc=$?
    ((rc == 0)) && checkp 10 parameters-short  '\x00\x00\x00\x01\x67' 'insufficient' || rc=$?
    ((rc == 0)) && check_file 0 mpeg-ts-family      crates/fss-container/tests/fixtures/avc_i64.ts -- 'container=mpeg-ts' 'media=video' || rc=$?
    ((rc == 0)) && check_file 10 mpeg-ts-short-budget crates/fss-container/tests/fixtures/avc_i64.ts --bytes 32 -- 'insufficient needed=189' || rc=$?
    ((rc == 0)) && check_file 0 annex-b-avc-params  crates/fss-packet/tests/fixtures/avc/baseline.264 --parameters -- 'container=annex-b' 'codec=h264' 'scope=configuration-prefix' 'coded_width=160' 'coded_height=128' || rc=$?
    ((rc == 0)) && check_file 0 mp4-avc-params      crates/fss-container/tests/fixtures/fragmented_av.mp4 --parameters -- 'container=iso-bmff' 'codec=h264' 'scope=configuration-prefix' 'track_id=1' 'inspected_bytes=1214' || rc=$?
    ((rc == 0)) && check_file 0 mp4-hevc-params     crates/fss-container/tests/fixtures/hevc_fragmented_av.mp4 --parameters -- 'container=iso-bmff' 'codec=h265' 'scope=configuration-prefix' 'track_id=1' 'bit_depth=8' || rc=$?
    ((rc == 0)) && check_file 0 mkv-avc-params      crates/fss-container/tests/fixtures/avc_av.mkv --parameters -- 'container=matroska' 'codec=h264' 'scope=configuration-prefix' 'track_number=1' || rc=$?
    ((rc == 0)) && check_file 0 mkv-live-params     crates/fss-container/tests/fixtures/avc_live.mkv --parameters -- 'container=matroska' 'codec=h264' 'scope=configuration-prefix' 'track_number=1' || rc=$?
    ((rc == 0)) && check_file 0 mkv-hevc-params     crates/fss-container/tests/fixtures/hevc_av.mkv --parameters -- 'container=matroska' 'codec=h265' 'scope=configuration-prefix' 'track_number=1' || rc=$?
    ((rc == 0)) && check_file 14 mp4-byte-limit     crates/fss-container/tests/fixtures/fragmented_av.mp4 --parameters --bytes 1213 -- 'limited' || rc=$?
    ((rc == 0)) && check_file 14 mp4-unit-limit     crates/fss-container/tests/fixtures/fragmented_av.mp4 --parameters --units 1 -- 'limited' || rc=$?
    ((rc == 0)) && check_file 14 annex-b-unit-limit crates/fss-packet/tests/fixtures/avc/baseline.264 --parameters --units 1 -- 'limited' || rc=$?
    ((rc == 0)) && check_file 2 bad-bytes-zero      crates/fss-container/tests/fixtures/fragmented_av.mp4 --bytes 0 -- 'error:' || rc=$?
    ((rc == 0)) && check_file 2 bad-units-no-params crates/fss-container/tests/fixtures/fragmented_av.mp4 --units 2 -- 'error:' || rc=$?
    exit "$rc"
  ) || return $?
  "${CARGO_CMD[@]}" test --locked -p fss-container "$@"
}

started_ns="$(python3 -c 'import time; print(time.time_ns())')"
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-media")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/media-steps.jsonl"
: > "$steps_log"
overall_status="passed"

run_step() {
  local step_id="$1"
  local pillar="$2"
  shift 2
  local log_name="${step_id}.log"
  local log_path="$RECEIPT_DIR/$log_name"
  local t0 t1 dur_ms rc status digest

  t0="$(python3 -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_path" 2>&1
  rc=$?
  if ((rc == 0)); then
    python3 -B "$VERIFIER" check-log "$log_path" "$@"
    rc=$?
  fi
  set -e
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  digest="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$log_path")"

  if ((rc == 0)); then
    status="passed"
  else
    status="failed"
    overall_status="failed"
  fi

  python3 - "$records" "$steps_log" "$LANE_ID" "$step_id" "$pillar" "$status" "$digest" "$log_name" "$dur_ms" "$@" <<'PY'
import json, os, pathlib, sys
rec_path, step_path, lane_id, step_id, pillar, status, digest, log_name, dur_ms = sys.argv[1:10]
argv = sys.argv[10:]
with pathlib.Path(rec_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"id": step_id, "status": status, "outputDigest": digest, "argv": argv}, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
with pathlib.Path(step_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "laneId": lane_id,
        "stepId": step_id,
        "pillar": pillar,
        "status": status,
        "outputDigest": digest,
        "logFile": log_name,
        "durationMs": int(dur_ms),
        "argv": argv,
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_media_lane",
    }, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
PY

  if ((rc != 0)); then
    printf '[FAIL] %s (%s/%s) — see %s\n' "$LANE_ID" "$pillar" "$step_id" "$log_path" >&2
    return 0
  fi
  printf '[PASS] %s (%s/%s) %s (%dms)\n' "$LANE_ID" "$pillar" "$step_id" "$digest" "$dur_ms" >&2
}

visit_steps "${STEP_PLAN[@]}"

finished_ns="$(python3 -c 'import time; print(time.time_ns())')"
source_commit="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
source_tree="git-tree:$(git rev-parse 'HEAD^{tree}' 2>/dev/null || printf unknown00000000)"
sibling_digest="${FSS_DSR_SIBLING_CLOSURE_DIGEST:-$(python3 "$ROOT/scripts/sibling_closure.py" "$ROOT")}"
host_digest="sha256:$(python3 -c 'import hashlib, os, platform; print(hashlib.sha256("|".join([platform.node(), platform.platform(), platform.machine(), os.environ.get("FSS_DSR_HOST_ID", "")]).encode()).hexdigest())')"
target="${FSS_TARGET_TRIPLE:-$(uname -s)-$(uname -m)}"
manifest_root="$(python3 scripts/manifest_audit.py 2>/dev/null | sed -n 's/^effectiveRoot=//p' | head -1 || true)"
[[ -n "$manifest_root" ]] || manifest_root="unavailable"

receipt_path="$RECEIPT_DIR/media-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-MEDIA-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
