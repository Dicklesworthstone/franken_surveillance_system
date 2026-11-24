#!/usr/bin/env bash
# CAP- RTSP lab ingest e2e (fss-2h5zq.37):
# Runs `fss-file import` (which superseded `fss-lab ingest` under fss-2h5zq.17/.18) across every
# checked-in RTSP transcript fixture in tests/fixtures/media/rtsp/ and cross-checks each root with
# `fss doctor --json --root`. Logs exit code, format, state trace, rtcp_mode, SR presence,
# continuity, capsule count, and post-refusal empty staging.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_rtsp_ingest.sh"

e2e_init "lab_rtsp_ingest" "fss-2h5zq.37" "$@"

OK_TRANSCRIPTS=(
    "clean|60|compound|true|0"
    "interleave_split|60|compound|true|0"
    "session_timeout_header|30|compound|true|0"
    "rtcp_rsize|60|reduced_size|true|0"
    "sr_absent|60|compound|false|0"
    "get_parameter_keepalive|60|compound|true|1"
)

REFUSED_TRANSCRIPTS=(
    "auth_required|ERR-RTSP-TRANSCRIPT-AUTH-OUT-OF-SCOPE-001"
    "bad_content_length|ERR-RTSP-TRANSCRIPT-PROTOCOL-001"
)

if [[ "$_E2E_LIST" -eq 1 ]]; then
    for row in "${OK_TRANSCRIPTS[@]}"; do
        IFS='|' read -r name _ _ _ _ <<< "$row"
        printf '%s\n' \
            "${name}_import" "${name}_import_exit" \
            "${name}_verify" "${name}_verify_exit" \
            "${name}_doctor" "${name}_doctor_exit"
    done
    for row in "${REFUSED_TRANSCRIPTS[@]}"; do
        IFS='|' read -r name _ <<< "$row"
        printf '%s\n' \
            "${name}_import" "${name}_import_exit" \
            "${name}_refusal" "${name}_refusal_exit" \
            "${name}_doctor" "${name}_doctor_exit"
    done
    printf '%s\n' "split_matches_clean_root"
    e2e_summary
fi

verify_ok_report() {
    python3 - "$1" "$2" "$3" "$4" "$5" "$6" <<'PY'
import json
import os
import sys

out_path, root_dir, exp_timeout, exp_mode, exp_sr, exp_ka = sys.argv[1:7]
kv = {}
with open(out_path, encoding="utf-8") as fh:
    for line in fh:
        line = line.rstrip("\n")
        if "=" in line:
            k, v = line.split("=", 1)
            kv.setdefault(k, v)

expected = {
    "format": "rtsp-transcript",
    "media_format": "rtsp-transcript",
    "rtsp_terminal_state": "closed",
    "rtsp_session_timeout_seconds": exp_timeout,
    "rtsp_keepalive_obligation": "not_applicable_recorded_transcript",
    "rtsp_sdp_codec": "H264",
    "rtsp_sdp_payload_type": "96",
    "rtsp_sdp_clock_rate_hz": "90000",
    "rtsp_rtcp_mode": exp_mode,
    "rtsp_sr_present": exp_sr,
    "rtsp_rtcp_finding_count": "0",
    "rtsp_keepalive_acked": exp_ka,
    "rtp_packet_count": "15",
    "access_unit_count": "5",
    "capsule_count": "5",
    "absence_certifiable": "false",
}
for k, exp in expected.items():
    got = kv.get(k)
    assert got == exp, f"{k}: expected {exp!r}, got {got!r}"

assert kv.get("rtsp_state_trace", "").endswith(",closed"), kv.get("rtsp_state_trace")
import_root = kv.get("import_root", "")
import_slot = kv.get("import_slot", "")
assert import_root.startswith("sha256:"), import_root
assert import_slot.startswith("rtp-"), import_slot
root_file = os.path.join(root_dir, "objects", "roots", f"{import_slot}.root")
assert os.path.isfile(root_file), f"missing published root record {root_file}"
root_digest_bytes = bytes.fromhex(import_root.removeprefix("sha256:"))
assert root_digest_bytes in open(root_file, "rb").read(), root_file

print(json.dumps({
    "format": kv["format"],
    "state_trace": kv["rtsp_state_trace"],
    "rtcp_mode": kv["rtsp_rtcp_mode"],
    "sr_present": kv["rtsp_sr_present"],
    "continuity": kv.get("continuity"),
    "capsule_count": int(kv["capsule_count"]),
    "import_root": import_root,
    "authority_sequence": int(kv["authority_sequence"]),
}, sort_keys=True))
PY
}

verify_refusal() {
    python3 - "$1" "$2" "$3" "$4" <<'PY'
import json
import os
import sys

out_path, err_path, root_dir, exp_id = sys.argv[1:5]
stdout = open(out_path, encoding="utf-8", errors="replace").read()
stderr = open(err_path, encoding="utf-8", errors="replace").read()
assert not stdout.strip(), f"expected empty stdout, got: {stdout!r}"
assert exp_id in stderr, f"expected {exp_id} in stderr: {stderr!r}"
assert "dcd98b7102dd2f0e8b11d0f600bfb0c093" not in stderr, "challenge nonce leaked into stderr"

objects_dir = os.path.join(root_dir, "objects", "spool", "objects")
staged = len(os.listdir(objects_dir)) if os.path.isdir(objects_dir) else 0
assert staged == 0, f"expected 0 staged objects after refusal, found {staged}"

print(json.dumps({
    "refusal_id": exp_id,
    "staged_objects": staged,
}, sort_keys=True))
PY
}

FSS_FILE_BIN="$(e2e_bin "fss-file")"
FSS_BIN="$(e2e_bin "fss")"
FIXTURE_DIR="${_E2E_REPO_ROOT}/tests/fixtures/media/rtsp"
WORK_DIR="$(e2e_tmpdir)"

CLEAN_ROOT_DIGEST=""
SPLIT_ROOT_DIGEST=""

for row in "${OK_TRANSCRIPTS[@]}"; do
    IFS='|' read -r name exp_timeout exp_mode exp_sr exp_ka <<< "$row"
    tfile="${FIXTURE_DIR}/${name}.transcript"
    troot="${WORK_DIR}/${name}"
    tout="${WORK_DIR}/${name}.stdout"
    e2e_step "${name}_import" -- bash -c '"$1" import --root "$2" --site site:e2e-rtsp-ingest --input "$3" --sensor sensor:e2e-rtsp --stream stream:e2e-rtsp --receive-time-ns 2000000000 --media-format rtsp-transcript > "$4"' \
        _ "$FSS_FILE_BIN" "$troot" "$tfile" "$tout"
    e2e_expect_exit "${name}_import_exit" 0
    if [[ -f "$tout" ]]; then
        e2e_step "${name}_verify" -- verify_ok_report "$tout" "$troot" "$exp_timeout" "$exp_mode" "$exp_sr" "$exp_ka"
        e2e_expect_exit "${name}_verify_exit" 0
        root_digest="$(grep '^import_root=' "$tout" | head -n 1 | cut -d= -f2-)"
        if [[ "$name" == "clean" ]]; then
            CLEAN_ROOT_DIGEST="$root_digest"
        elif [[ "$name" == "interleave_split" ]]; then
            SPLIT_ROOT_DIGEST="$root_digest"
        fi
    fi
    e2e_step "${name}_doctor" -- "$FSS_BIN" doctor --json --root "$troot"
    e2e_expect_exit "${name}_doctor_exit" 0
done

for row in "${REFUSED_TRANSCRIPTS[@]}"; do
    IFS='|' read -r name exp_err <<< "$row"
    tfile="${FIXTURE_DIR}/${name}.transcript"
    troot="${WORK_DIR}/${name}"
    tout="${WORK_DIR}/${name}.stdout"
    terr="${WORK_DIR}/${name}.stderr"
    e2e_step "${name}_import" -- bash -c '"$1" import --root "$2" --site site:e2e-rtsp-ingest --input "$3" --sensor sensor:e2e-rtsp --stream stream:e2e-rtsp --receive-time-ns 2000000000 --media-format rtsp-transcript > "$4" 2> "$5"' \
        _ "$FSS_FILE_BIN" "$troot" "$tfile" "$tout" "$terr"
    e2e_expect_exit "${name}_import_exit" 1
    e2e_step "${name}_refusal" -- verify_refusal "$tout" "$terr" "$troot" "$exp_err"
    e2e_expect_exit "${name}_refusal_exit" 0
    e2e_step "${name}_doctor" -- "$FSS_BIN" doctor --json --root "$troot"
    e2e_expect_exit "${name}_doctor_exit" 0
done

e2e_expect_eq "split_matches_clean_root" "$CLEAN_ROOT_DIGEST" "$SPLIT_ROOT_DIGEST"

e2e_summary
