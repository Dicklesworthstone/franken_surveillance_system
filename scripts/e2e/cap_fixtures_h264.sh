#!/usr/bin/env bash
# scripts/e2e/cap_fixtures_h264.sh
# End-to-end verification for CAP- fixtures H.264/rtpdump (fss-2h5zq.4).
# Strictly conforms to the CAP- E2E harness specification and scripts/e2e/lib.sh.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null || pwd)"

SUITE_NAME="cap_fixtures_h264"
BEAD_ID="fss-2h5zq.4"

# Base fixture steps
FIXTURE_STEPS=(
    "clean_264"
    "clean_rtp"
    "loss_rtp"
    "reorder_rtp"
    "duplicate_rtp"
    "ssrc_reset_rtp"
    "truncated_last_record_rtp"
    "large_gap_rtp"
)

# Relative file paths for fixtures (under FSS_E2E_FIXTURE_MEDIA_DIR or tests/fixtures/media)
FIXTURE_MEDIA_DIR="${FSS_E2E_FIXTURE_MEDIA_DIR:-${REPO_ROOT}/tests/fixtures/media}"

declare -A FIXTURE_PATHS=(
    ["clean_264"]="h264/clean.264"
    ["clean_rtp"]="rtp/clean.rtp"
    ["loss_rtp"]="rtp/loss.rtp"
    ["reorder_rtp"]="rtp/reorder.rtp"
    ["duplicate_rtp"]="rtp/duplicate.rtp"
    ["ssrc_reset_rtp"]="rtp/ssrc_reset.rtp"
    ["truncated_last_record_rtp"]="rtp/truncated_last_record.rtp"
    ["large_gap_rtp"]="rtp/large_gap.rtp"
)

# All known valid steps (fixtures, ffprobe observations, and cargo test target)
ALL_VALID_STEPS=(
    "clean_264"
    "clean_rtp"
    "loss_rtp"
    "reorder_rtp"
    "duplicate_rtp"
    "ssrc_reset_rtp"
    "truncated_last_record_rtp"
    "large_gap_rtp"
    "ffprobe_clean_264"
    "ffprobe_clean_rtp"
    "ffprobe_loss_rtp"
    "ffprobe_reorder_rtp"
    "ffprobe_duplicate_rtp"
    "ffprobe_ssrc_reset_rtp"
    "ffprobe_truncated_last_record_rtp"
    "ffprobe_large_gap_rtp"
    "media_fixture_h264_contract"
)

verify_fixture() {
    local step="$1"
    python3 -B -c '
import sys, os, json, hashlib

media_dir = sys.argv[1]
step = sys.argv[2]

step_map = {
    "clean_264": ("h264/fixture_manifest.json", "h264/clean.264", "clean.264"),
    "clean_rtp": ("rtp/fixture_manifest.json", "rtp/clean.rtp", "clean.rtp"),
    "loss_rtp": ("rtp/fixture_manifest.json", "rtp/loss.rtp", "loss.rtp"),
    "reorder_rtp": ("rtp/fixture_manifest.json", "rtp/reorder.rtp", "reorder.rtp"),
    "duplicate_rtp": ("rtp/fixture_manifest.json", "rtp/duplicate.rtp", "duplicate.rtp"),
    "ssrc_reset_rtp": ("rtp/fixture_manifest.json", "rtp/ssrc_reset.rtp", "ssrc_reset.rtp"),
    "truncated_last_record_rtp": ("rtp/fixture_manifest.json", "rtp/truncated_last_record.rtp", "truncated_last_record.rtp"),
    "large_gap_rtp": ("rtp/fixture_manifest.json", "rtp/large_gap.rtp", "large_gap.rtp"),
}

if step not in step_map:
    sys.stderr.write(f"Error: unknown fixture step: {step}\n")
    sys.exit(1)

rel_man, rel_path, fname = step_map[step]
man_path = os.path.join(media_dir, rel_man)
fix_path = os.path.join(media_dir, rel_path)
man_dir = os.path.dirname(man_path)

if os.path.islink(man_dir) or not os.path.isdir(man_dir):
    sys.stderr.write(f"Error: fixture directory missing or symlinked: {os.path.dirname(rel_man)}\n")
    sys.exit(1)

if os.path.islink(man_path) or not os.path.isfile(man_path):
    sys.stderr.write(f"Error: manifest file missing or symlinked: {rel_man}\n")
    sys.exit(1)

def unique_keys(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate manifest key {key}")
        fields[key] = value
    return fields

try:
    with open(man_path, "r", encoding="utf-8") as f:
        man = json.load(f, object_pairs_hook=unique_keys)
except (json.JSONDecodeError, ValueError, OSError) as e:
    sys.stderr.write(f"Error: failed to parse manifest {rel_man}: {e}\n")
    sys.exit(1)

if not isinstance(man, dict):
    sys.stderr.write(f"Error: invalid manifest root in {rel_man} (expected object, got {type(man).__name__})\n")
    sys.exit(1)

schema = man.get("schema")
if schema != "fss.media_fixture.manifest.v1":
    sys.stderr.write(f"Error: unexpected manifest schema in {rel_man}: {schema!r}\n")
    sys.exit(1)

fixtures = man.get("fixtures")
if not isinstance(fixtures, list):
    sys.stderr.write(f"Error: manifest {rel_man} fixtures field must be a list\n")
    sys.exit(1)

man_dir = os.path.dirname(man_path)

# Verify every fixture listed in manifest is unique, safe, and a real non-symlink file on disk
seen_names = set()
for fix_entry in fixtures:
    if not isinstance(fix_entry, dict):
        sys.stderr.write(f"Error: non-object fixture entry in {rel_man}\n")
        sys.exit(1)
    name = fix_entry.get("name")
    if (
        not isinstance(name, str)
        or not name
        or "\x00" in name
        or "/" in name
        or "\\" in name
        or name in (".", "..")
    ):
        sys.stderr.write(f"Error: unsafe fixture name in {rel_man}: {name!r}\n")
        sys.exit(1)
    if name in seen_names:
        sys.stderr.write(f"Error: duplicate fixture name in {rel_man}: {name!r}\n")
        sys.exit(1)
    seen_names.add(name)
    target = os.path.join(man_dir, name)
    if os.path.islink(target) or not os.path.isfile(target):
        sys.stderr.write(f"Error: manifest {rel_man} lists absent or symlinked file: {name}\n")
        sys.exit(1)

# Find entry for this fixture
entries = [item for item in fixtures if item.get("name") == fname]
if len(entries) != 1:
    sys.stderr.write(f"Error: expected one entry for {fname} in manifest {rel_man}, found {len(entries)}\n")
    sys.exit(1)

expected_sha = entries[0].get("sha256")
if not isinstance(expected_sha, str) or not expected_sha:
    sys.stderr.write(f"Error: missing sha256 for {fname} in manifest\n")
    sys.exit(1)

expected_len = entries[0].get("byte_len")
if isinstance(expected_len, bool) or not isinstance(expected_len, int) or expected_len <= 0:
    sys.stderr.write(f"Error: invalid byte_len for {fname} in manifest: {expected_len!r}\n")
    sys.exit(1)

if os.path.islink(fix_path) or not os.path.isfile(fix_path):
    sys.stderr.write(f"Error: fixture file missing or symlinked: {rel_path}\n")
    sys.exit(1)

if os.path.getsize(fix_path) == 0:
    sys.stderr.write(f"Error: fixture file is empty: {rel_path}\n")
    sys.exit(1)

with open(fix_path, "rb") as f:
    data = f.read()

if len(data) != expected_len:
    sys.stderr.write(f"Error: byte_len mismatch for {rel_path}: expected {expected_len}, got {len(data)}\n")
    sys.exit(1)

actual_sha = hashlib.sha256(data).hexdigest()
if actual_sha != expected_sha:
    sys.stderr.write(f"Error: SHA-256 mismatch for {rel_path}: expected {expected_sha}, got {actual_sha}\n")
    sys.exit(1)

print(f"OK: {step} ({rel_path}) sha256={actual_sha}")
sys.exit(0)
' "$FIXTURE_MEDIA_DIR" "$step"
}

run_ffprobe() {
    local step="$1"
    local rel_path="${FIXTURE_PATHS[$step]:-}"
    if [[ -z "$rel_path" ]]; then
        echo "Error: unknown fixture step: $step" >&2
        return 1
    fi
    local full_path="${FIXTURE_MEDIA_DIR}/${rel_path}"
    if [[ ! -f "$full_path" ]]; then
        echo "Error: fixture file not found: $rel_path" >&2
        return 1
    fi
    python3 -B - "$full_path" <<'PY'
import json
import subprocess
import sys

# Keep ffprobe's decoder diagnostics on stderr. The corpus promises NAL syntax only.
probe = subprocess.run([
    "ffprobe", "-v", "error", "-show_packets", "-show_data",
    "-show_entries", "format=format_name:packet=size,data", "-of", "json", sys.argv[1],
], stdout=subprocess.PIPE)
if probe.returncode:
    print(json.dumps(dict(status="ffprobe_rejected_input", packet_count=None,
                          nal_count=None, ffprobe_exit=probe.returncode)))
    sys.exit(probe.returncode)

report = json.loads(probe.stdout)
packets = report.get("packets", [])
fmt = report["format"]["format_name"]
nal_count = None
if fmt == "h264":
    # A three-byte delimiter occurs exactly once in either Annex-B prefix.
    # Count in ffprobe's packet payloads, independent of the fixture manifest.
    nal_count = 0
    for packet in packets:
        rows = packet["data"].splitlines()
        payload = bytes.fromhex(" ".join(row.split(": ", 1)[1].split("  ", 1)[0]
                                         for row in rows if row))
        if len(payload) != int(packet["size"]):
            sys.exit("ffprobe packet data length differs from reported size")
        nal_count += payload.count(b"\x00\x00\x01")
print(json.dumps(dict(status="observed", format=fmt, packet_count=len(packets),
                      nal_count=nal_count, ffprobe_exit=probe.returncode)))
PY
}

# CLI Argument parsing
ONLY=""
LIST=0
args=("$@")
idx=0
while [[ $idx -lt ${#args[@]} ]]; do
    arg="${args[$idx]}"
    case "$arg" in
        --list)
            LIST=1
            idx=$((idx + 1))
            ;;
        --only=*)
            ONLY="${arg#*=}"
            idx=$((idx + 1))
            ;;
        --only)
            idx=$((idx + 1))
            if [[ $idx -ge ${#args[@]} ]]; then
                echo "Error: --only requires an argument" >&2
                exit 2
            fi
            ONLY="${args[$idx]}"
            idx=$((idx + 1))
            ;;
        *)
            idx=$((idx + 1))
            ;;
    esac
done

# If --only was specified, validate step name
if [[ -n "$ONLY" ]]; then
    found_valid=0
    for s in "${ALL_VALID_STEPS[@]}"; do
        if [[ "$s" == "$ONLY" ]]; then
            found_valid=1
            break
        fi
    done
    if [[ $found_valid -eq 0 ]]; then
        echo "Error: unknown step name: $ONLY" >&2
        exit 2
    fi
fi

if [[ "$LIST" -eq 1 ]]; then
    for s in "${ALL_VALID_STEPS[@]}"; do
        echo "$s"
    done
    exit 0
fi

# If shared lib.sh is present, use it
if [[ -f "${SCRIPT_DIR}/lib.sh" ]]; then
    source "${SCRIPT_DIR}/lib.sh"

    if [[ -n "$ONLY" && "$ONLY" == ffprobe_* ]]; then
        fixture_step="${ONLY#ffprobe_}"
        e2e_args=()
        for a in "$@"; do
            if [[ "$a" == "--only=$ONLY" ]]; then
                e2e_args+=("--only=${fixture_step},${ONLY}")
            elif [[ "$a" == "$ONLY" ]]; then
                e2e_args+=("${fixture_step},${ONLY}")
            else
                e2e_args+=("$a")
            fi
        done
        e2e_init "$SUITE_NAME" "$BEAD_ID" "${e2e_args[@]}"
    else
        e2e_init "$SUITE_NAME" "$BEAD_ID" "$@"
    fi

    for step in "${FIXTURE_STEPS[@]}"; do
        e2e_step "$step" -- verify_fixture "$step"
        e2e_expect_exit "$step" 0

        if command -v ffprobe >/dev/null 2>&1; then
            e2e_step "ffprobe_${step}" -- run_ffprobe "$step"
        else
            if type e2e_skip >/dev/null 2>&1; then
                e2e_skip "ffprobe_${step}" "ffprobe not found on PATH"
            fi
        fi
    done

    if [[ -z "$ONLY" || "$ONLY" == "media_fixture_h264_contract" ]]; then
        _CAP_FIXTURES_H264_ROSTER=(
            media_fixture_h264_regeneration_identity
            media_fixture_h264_manifest_integrity
            fixture_wire_clean_rtp
            fixture_wire_loss_rtp
            fixture_wire_reorder_rtp
            fixture_wire_duplicate_rtp
            fixture_wire_ssrc_reset_rtp
            fixture_wire_truncated_last_record_rtp
            fixture_wire_large_gap_rtp
            media_fixture_h264_fua_contiguity_and_markers
            media_fixture_h264_non_default_params_nal_equivalence
            media_fixture_h264_tamper_detection
            media_fixture_h264_named_manifest_row
        )
        FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_FIXTURES_H264_ROSTER[*]}")"
        export FSS_EXPECTED_ROSTER
        e2e_cargo_test "fss-reference" "media_fixture_h264_contract"
    fi

    e2e_summary
    exit $?
fi


# lib.sh is the only supported harness (fss-2h5zq.1 landed): fail closed when absent.
echo "Error: scripts/e2e/lib.sh is required (CAP- E2E harness); standalone fallback removed [fss-9gj41]" >&2
exit 1
