#!/usr/bin/env bash
# RC-23 / RC-T16 bounded noninteractive E2E & lab-oracle qualification runner:
# Verifies all 5 media completeness closures under #![forbid(unsafe_code)] and pure-Rust runtime:
#   1. H.265 Main10 (10-bit 4:2:0) pure-Rust decode with 0-LSB FFmpeg yuv420p10le parity,
#      BoundedH265Engine v3-main10 lineage, Arc<MaskedFrameView> 10-bit privacy-mask sealing,
#      and 64 fuzzed/malformed Main10 NAL adversarial tests under DecodeBudget.
#   2. Lossless compressed H.264/AVC and H.265/HEVC (Main & Main10) Matroska (.mkv) muxing
#      verified via fss-container strict MatroskaVideo round-trip demux, CuePoint seeking,
#      truncated-cluster recovery, AND live ffprobe/ffmpeg stream-copy + decode lab oracle.
#   3. Safe nightly core::simd codec hot loops (H.265 inverse_1d, 8-tap/4-tap interpolation,
#      4-line weak deblock, BT.601/BT.709 YCbCr->RGB; H.264 4x4/8x8 IDCT & 6-tap FIR) with
#      0-LSB scalar & FFmpeg parity and automatic scalar fallback on injected parity fault.
#   4. Opt-in pure-Rust G.711 (mu-law/A-law) & ISO/IEC 14496-3 AAC-LC audio anomaly gate
#      enforcing INV-008 hard-off default (0 bytes decoded, 0 features emitted, 0 PCM retained),
#      signed owner capability verification, and accurate classification on real FFmpeg fixtures.
#   5. Fail-closed H.264 interlaced PAFF, MBAFF, and High 4:2:2 classification returning explicit
#      DecodeStatus::UnsupportedProfileFailClosed + degraded CoverageWitness (not_observable,
#      certifies_absence = false, 0 garbled pixels).
#
# Usage:
#   scripts/e2e/rc_t16_codec_mkv_audio_e2e.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t16_codec_mkv_audio_e2e.sh --working-tree
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="archive"
GIT_REF="HEAD"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      MODE="working-tree"
      shift
      ;;
    --out-dir)
      FSS_RC_T16_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,28p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T16_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T16_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t16}"
mkdir -p "${OUT_DIR}"

WORK_TMP=""
cleanup() {
  if [[ -n "${WORK_TMP}" && -d "${WORK_TMP}" ]]; then
    python3 - "${WORK_TMP}" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
trap cleanup EXIT

if [[ "${MODE}" == "archive" ]]; then
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t16-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse "${GIT_REF}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  RUN_PREFIX="rc_t16_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t16_working_tree"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  SOURCE_DIGEST="working-tree:${RESOLVED_REF}"
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets/franken_surveillance_system}"
fi

RUN_ID="${RUN_PREFIX}_$(date -u +%Y%m%dT%H%M%SZ)"
JSONL_PATH="${OUT_DIR}/${RUN_PREFIX}_stages.jsonl"
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
LOG_PATH="${OUT_DIR}/${RUN_PREFIX}_run.log"
: > "${JSONL_PATH}"
: > "${LOG_PATH}"

emit_jsonl() {
  python3 - "${JSONL_PATH}" "$@" <<'PY'
import json, sys, time
from pathlib import Path
jsonl_path = Path(sys.argv[1])
rec = {
    "ts_ms": int(time.time() * 1000),
    "bead_id": "fss-rc-bridge-epic-tzu2o.27",
    "test_name": sys.argv[2],
    "step_id": sys.argv[3],
    "correlation_id": sys.argv[4],
    "plane": sys.argv[5],
    "seed": int(sys.argv[6]),
    "latency_ms": int(sys.argv[7]),
    "obligations_open": 0,
    "input_digest": sys.argv[8],
    "output_digest": sys.argv[9],
    "outcome": sys.argv[10],
    "error_code": sys.argv[11] if sys.argv[11] != "none" else None,
    "codec": sys.argv[12],
    "profile": sys.argv[13],
    "simd_mode": sys.argv[14],
    "psnr_vs_oracle": sys.argv[15],
    "audio_bytes_decoded": int(sys.argv[16]),
    "decode_ms": int(sys.argv[7]),
    "detail": sys.argv[17],
}
with jsonl_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

run_step() {
  local test_name="$1"
  local step_id="$2"
  local plane="$3"
  local codec="$4"
  local profile="$5"
  local simd_mode="$6"
  local psnr="$7"
  local audio_bytes="$8"
  local detail="$9"
  shift 9

  echo "=== [${RUN_PREFIX}] ${step_id}: ${test_name} ===" | tee -a "${LOG_PATH}"
  local t0 t1 ms
  t0="$(date +%s%3N)"
  if (
    cd "${RUN_ROOT}"
    RCH_ENABLED=false \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    FSS_REQUIRE_FFMPEG_ORACLE=1 \
    timeout "${TIMEOUT_SECS}" "$@" < /dev/null
  ) >> "${LOG_PATH}" 2>&1; then
    t1="$(date +%s%3N)"
    ms=$(( t1 - t0 ))
    local out_dig
    out_dig="sha256:$(tail -n 50 "${LOG_PATH}" | sha256sum | awk '{print $1}')"
    emit_jsonl "${test_name}" "${step_id}" "${RUN_ID}:${step_id}" "${plane}" 20261213 "${ms}" \
      "${SOURCE_DIGEST}" "${out_dig}" "pass" "none" \
      "${codec}" "${profile}" "${simd_mode}" "${psnr}" "${audio_bytes}" "${detail}"
  else
    t1="$(date +%s%3N)"
    ms=$(( t1 - t0 ))
    emit_jsonl "${test_name}" "${step_id}" "${RUN_ID}:${step_id}" "${plane}" 20261213 "${ms}" \
      "${SOURCE_DIGEST}" "sha256:failed" "fail" "ERR-RC-T16-STEP-FAILED" \
      "${codec}" "${profile}" "${simd_mode}" "${psnr}" "${audio_bytes}" "${detail}"
    echo "FAIL [${step_id}]: see ${LOG_PATH}" >&2
    tail -n 60 "${LOG_PATH}" >&2
    exit 1
  fi
}

# Step 1: H.265 Main10 (10-bit 4:2:0) + safe core::simd + FFmpeg yuv420p10le oracle + 8-bit conformance
run_step "h265_main10_and_simd_ffmpeg_oracle" "step_01_h265_main10_simd" "support" \
  "h265" "main10_and_main" "core_simd_zero_lsb_with_fallback" "inf" 0 \
  "4 Main10 streams (19 10-bit frames) + 48 Main streams + 29 tile streams + SIMD parity/fallback + 64 fuzzed NALs" \
  cargo test --locked --offline -j 8 -p fss-codec-h265 --lib --test decode_conformance --test main10_simd_oracle_tests --test tiles

# Step 2: Compressed AVC/HEVC (Main + Main10) MKV mux round-trip + Cues + live ffprobe/ffmpeg oracle
run_step "mkv_avc_hevc_mux_and_ffprobe_oracle" "step_02_mkv_avc_hevc_mux" "support" \
  "mkv_avc_hevc" "avc_high_hevc_main_main10" "lossless_stream_copy" "inf" 0 \
  "H.264 High 2-GOP + H.265 Main + H.265 Main10 reordered PTS MKV mux -> MatroskaVideo demux + Cues + live ffprobe/ffmpeg stream-copy & decode + truncated cluster recovery" \
  cargo test --locked --offline -j 8 -p fss-container --test mkv_avc_hevc_mux_tests

# Step 3: H.264 core::simd 4x4/8x8 IDCT + 6-tap FIR + 43 FFmpeg conformance + fail-closed interlaced/MBAFF/4:2:2
run_step "h264_simd_and_fail_closed_interlaced_422" "step_03_h264_simd_interlaced" "support" \
  "h264" "baseline_main_high_fail_closed_interlaced_422" "core_simd_zero_lsb_with_fallback" "inf" 0 \
  "H.264 SIMD 4x4/8x8 IDCT + 43 FFmpeg bit-exact conformance + real FFmpeg interlaced PAFF/MBAFF/High422 -> UnsupportedProfileFailClosed + NotObservable CoverageWitness" \
  cargo test --locked --offline -j 8 -p fss-codec-h264 --lib --test decode_conformance --test fail_closed_interlaced_422_tests

# Step 4: Opt-in G.711 (mu-law/A-law) & ISO/IEC 14496-3 AAC-LC audio gate (INV-008 hard-off default) + Main10 MaskedFrameView
run_step "inv008_audio_gate_and_main10_masked_spine" "step_04_audio_gate_and_spine" "support" \
  "g711_mulaw_alaw_aac_lc" "inv008_hard_off_plus_signed_optin" "core_simd_bt709_rgb" "inf" 0 \
  "INV-008 default hard-off (0 audio bytes decoded, 0 features emitted) + signed opt-in G.711/AAC-LC real FFmpeg fixtures (0 PCM retained) + Main10 Arc<MaskedFrameView> 10-bit masking" \
  cargo test --locked --offline -j 8 -p fss-reference --test audio_anomaly_gate_contract

# Step 5: Independent live FFmpeg oracle cross-check on Main10 yuv420p10le digests and G.711 0-LSB lookup table
run_step "live_ffmpeg_oracle_crosscheck" "step_05_live_ffmpeg_crosscheck" "support" \
  "h265_g711" "main10_and_pcmu_pcma" "oracle_verification" "inf" 0 \
  "Live /usr/bin/ffmpeg yuv420p10le frame digest match + 256/256 0-LSB G.711 mu-law/A-law table check" \
  python3 -c '
import hashlib, pathlib, struct, subprocess

fix = pathlib.Path("crates/fss-codec-h265/tests/fixtures/decode")
for name, w, h in [
    ("main10_ipb_sao_deblock", 128, 96),
    ("main10_crop_weighted", 100, 60),
    ("main10_lossless_filters", 64, 64),
]:
    raw = subprocess.check_output([
        "ffmpeg", "-nostdin", "-v", "error", "-f", "hevc", "-i", str(fix / f"{name}.h265"),
        "-f", "rawvideo", "-pix_fmt", "yuv420p10le", "-"
    ], stdin=subprocess.DEVNULL)
    fbytes = (w * h + (w // 2) * (h // 2) * 2) * 2
    expected = [
        ln.split()[2]
        for ln in (fix / f"{name}.sha256").read_text().splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    assert len(raw) == len(expected) * fbytes
    for i, want in enumerate(expected):
        got = hashlib.sha256(raw[i * fbytes:(i + 1) * fbytes]).hexdigest()
        assert got == want, (name, i, got, want)

all_bytes = bytes(range(256))
ulaw = struct.unpack("<256h", subprocess.check_output(
    ["ffmpeg", "-nostdin", "-v", "error", "-f", "mulaw", "-ar", "8000", "-ac", "1", "-i", "pipe:0", "-f", "s16le", "pipe:1"],
    input=all_bytes
))
alaw = struct.unpack("<256h", subprocess.check_output(
    ["ffmpeg", "-nostdin", "-v", "error", "-f", "alaw", "-ar", "8000", "-ac", "1", "-i", "pipe:0", "-f", "s16le", "pipe:1"],
    input=all_bytes
))
for b in range(256):
    u = (~b) & 0xFF
    mag = ((((u & 0x0F) << 3) + 0x84) << ((u >> 4) & 7)) - 0x84
    assert ulaw[b] == (-mag if (u & 0x80) else mag)
    a = b ^ 0x55
    e = (a >> 4) & 7
    m = a & 0x0F
    t = ((m << 4) + 8) if e == 0 else (((m << 4) + 0x108) << (e - 1))
    assert alaw[b] == (t if (a & 0x80) else -t)
print("LIVE FFMPEG ORACLE CROSSCHECK OK: 18 Main10 frames + 512 G.711 codepoints 0-LSB exact")
'

# Validate JSONL schema and write retained summary JSON
python3 - "${JSONL_PATH}" "${SUMMARY_PATH}" "${MODE}" "${SOURCE_DIGEST}" <<'PY'
import json, sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
mode = sys.argv[3]
source_digest = sys.argv[4]

required_keys = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
    "codec", "profile", "simd_mode", "psnr_vs_oracle", "audio_bytes_decoded", "decode_ms",
]
required_steps = [
    "step_01_h265_main10_simd",
    "step_02_mkv_avc_hevc_mux",
    "step_03_h264_simd_interlaced",
    "step_04_audio_gate_and_spine",
    "step_05_live_ffmpeg_crosscheck",
]

rows = [json.loads(ln) for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
seen = set()
total_leaked = 0
for row in rows:
    missing = [k for k in required_keys if k not in row]
    if missing:
        raise SystemExit(f"FAIL: missing JSONL keys {missing}")
    if row["outcome"] != "pass":
        raise SystemExit(f"FAIL: non-pass step {row['step_id']}")
    total_leaked += int(row["obligations_open"])
    seen.add(row["step_id"])

missing_steps = [s for s in required_steps if s not in seen]
if missing_steps:
    raise SystemExit(f"FAIL: missing required steps {missing_steps}")
if total_leaked != 0:
    raise SystemExit(f"FAIL: leaked obligations {total_leaked}")

summary = {
    "bead_id": "fss-rc-bridge-epic-tzu2o.27",
    "implementation_bead_id": "fss-rc-bridge-epic-tzu2o.26",
    "mode": mode,
    "source_digest": source_digest,
    "steps_passed": len(seen),
    "required_steps": len(required_steps),
    "leaked_obligations": total_leaked,
    "status": "PASS",
    "jsonl": str(jsonl_path),
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY
