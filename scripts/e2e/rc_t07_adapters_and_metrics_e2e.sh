#!/usr/bin/env bash
set -euo pipefail

# RC-T07 — Multi-Protocol Camera Adapter (TUTK, UniFi, ONVIF+PTZ, RTP/UDP+RTCP,
# Linux V4L2/UVC, BT.709/BT.601 FFmpeg oracle, Optical Health, Honest Tuya,
# Loopback Prometheus /metrics, Opt-In Read-Only Home Assistant) E2E Qualification Script.
#
# Supports:
#   --working-tree    Run directly against the active working tree (default: disposable git archive)
#   --out-dir <path>  Artifact output directory (default: qualification-artifacts/reality-check-2026-12-12/rc-t07)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKING_TREE=0
OUT_DIR="${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t07"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      WORKING_TREE=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
export FSS_TEST_LOG_DIR="${OUT_DIR}"
export FSS_RUN_ID="${RUN_ID}"
export RCH_ENABLED=false

WORK_DIR="${REPO_ROOT}"
ARCHIVE_TMP=""
if [[ "${WORKING_TREE}" -eq 0 ]]; then
  ARCHIVE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc_t07_archive.XXXXXX")"
  trap '[[ -n "${ARCHIVE_TMP}" ]] && rm -rf "${ARCHIVE_TMP}"' EXIT
  git -C "${REPO_ROOT}" archive HEAD | tar -x -C "${ARCHIVE_TMP}"
  WORK_DIR="${ARCHIVE_TMP}"
fi

cd "${WORK_DIR}"

echo "[rc-t07] Stage 1/5: H.265 SPS VUI VideoSignal unit tests"
cargo test --locked --offline -j 8 -p fss-codec-h265 --lib

echo "[rc-t07] Stage 2/5: RTP-over-UDP + RTCP SR/RR + FORMAL-010 skew clamp + FSS-049 TCP fallback fault suite"
cargo test --locked --offline -j 8 -p fss-reference --test rtp_udp_fault_tests -- --nocapture

echo "[rc-t07] Stage 3/5: Linux V4L2/UVC capture + hot-unplug/replug + INV-008 /proc/self/fd audit + BT.601/BT.709 FFmpeg oracle + honest Tuya"
cargo test --locked --offline -j 8 -p fss-reference --test uvc_v4l2_tests -- --nocapture

echo "[rc-t07] Stage 4/5: Loopback daemon adapter matrix (TUTK DTLS, UniFi HTTPS+RTSPS H.264/H.265, ONVIF HTTPS+PullPoint+Leased PTZ, Optical Health + BOCPD, Prometheus /metrics 4-cam, Home Assistant read-only)"
cargo test --locked --offline -j 8 -p fss-daemon --test adapter_matrix_e2e -- --nocapture

echo "[rc-t07] Stage 5/5: Hardware-gated Wyze TUTK + physical V4L2/UVC probe (strictly honest: emits hardware_unavailable when absent, NEVER passed!)"
HW_JSONL="${OUT_DIR}/rc-t07_hardware_gate_${RUN_ID}.jsonl"
TS_MS="$(date -u +%s000)"

if [[ -n "${FSS_WYZE_LIVE_CONFIG:-}" && -f "${FSS_WYZE_LIVE_CONFIG}" ]]; then
  echo "[rc-t07] Wyze live config detected at ${FSS_WYZE_LIVE_CONFIG}; running fss-capture-tutk..."
  if FSS_MULTICALL_ARGV0=fss-capture-tutk cargo run --locked --offline -j 8 -p fss-cli --bin fss -- --config "${FSS_WYZE_LIVE_CONFIG}" --max-frames 5 >/dev/null; then
    WYZE_OUTCOME="passed"
    WYZE_DETAIL="direct pure-Rust fss-capture-tutk captured live frames from owner-authorized Wyze camera"
  else
    WYZE_OUTCOME="failed"
    WYZE_DETAIL="direct pure-Rust fss-capture-tutk failed against configured live Wyze hardware"
    exit 1
  fi
else
  WYZE_OUTCOME="hardware_unavailable"
  WYZE_DETAIL="FSS_WYZE_LIVE_CONFIG not set or absent on this headless CI host; honestly recorded as hardware_unavailable (never passed)"
fi

if ls /dev/video* >/dev/null 2>&1; then
  V4L2_HW_OUTCOME="hardware_present"
  V4L2_HW_DETAIL="host exposes /dev/video* capture node(s)"
else
  V4L2_HW_OUTCOME="hardware_unavailable"
  V4L2_HW_DETAIL="zero /dev/video* devices present on this headless host; honestly recorded as hardware_unavailable (never passed)"
fi

cat > "${HW_JSONL}" <<EOF
{"ts_ms":${TS_MS},"bead_id":"RC-T07","test_name":"rc_t07_hardware_gate_wyze_tutk","step_id":"wyze_direct_rust_capture","correlation_id":"rc-t07:hw:wyze","plane":"authority","seed":0,"latency_ms":0.000,"obligations_open":0,"input_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","output_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","outcome":"${WYZE_OUTCOME}","error_code":"","detail":"${WYZE_DETAIL}"}
{"ts_ms":${TS_MS},"bead_id":"RC-T07","test_name":"rc_t07_hardware_gate_v4l2_uvc","step_id":"physical_v4l2_probe","correlation_id":"rc-t07:hw:v4l2","plane":"authority","seed":0,"latency_ms":0.000,"obligations_open":0,"input_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","output_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","outcome":"${V4L2_HW_OUTCOME}","error_code":"","detail":"${V4L2_HW_DETAIL}"}
EOF

python3 - "${OUT_DIR}" "${RUN_ID}" <<'PY'
import glob, json, os, sys

out_dir, run_id = sys.argv[1], sys.argv[2]
required_fields = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
files = sorted(glob.glob(os.path.join(out_dir, f"rc-t07_*_{run_id}.jsonl")))
assert files, f"no JSONL files produced for run_id={run_id}"
records = []
for fpath in files:
    with open(fpath, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            missing = required_fields - set(obj.keys())
            assert not missing, f"{fpath}:{lineno} missing fields {missing}"
            assert obj["obligations_open"] == 0, f"{fpath}:{lineno} leaked obligations!"
            assert obj["outcome"] in {"passed", "hardware_unavailable", "hardware_present"}, (
                f"{fpath}:{lineno} unexpected outcome {obj['outcome']}"
            )
            records.append(obj)

summary = {
    "bead_id": "RC-T07",
    "target_bead": "RC-08",
    "run_id": run_id,
    "jsonl_files": [os.path.basename(f) for f in files],
    "total_records": len(records),
    "passed_records": sum(1 for r in records if r["outcome"] == "passed"),
    "hardware_unavailable_records": sum(1 for r in records if r["outcome"] == "hardware_unavailable"),
    "obligations_open_total": sum(int(r["obligations_open"]) for r in records),
}
summary_path = os.path.join(out_dir, f"rc-t07_summary_{run_id}.json")
with open(summary_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
    fh.write("\n")
print(json.dumps(summary, indent=2))
PY

echo "[rc-t07] ALL 5 STAGES COMPLETE — artifacts written to ${OUT_DIR}"
