#!/usr/bin/env bash
# scripts/e2e/cap_fixtures_jpeg.sh
# End-to-end verification for CAP- fixtures JPEG/MJPEG (fss-2h5zq.6).
# Strictly conforms to the CAP- E2E harness specification and scripts/e2e/lib.sh.
#
# Verifies:
# - Every committed JPEG (13) fixture against tests/fixtures/media/jpeg/fixture_manifest.json
#   (duplicate-key rejection, file_sha256, file_size, SOI/EOI framing, complete set).
# - Every committed MJPEG (5) fixture against tests/fixtures/media/mjpeg/fixture_manifest.json
#   (duplicate-key rejection, file_sha256, file_size, frame_count, per-frame slice sha256s).
# - Optional lab oracle observation via djpeg or ffmpeg (decoded pixel digest + PSNR >= 30.0 dB
#   vs brown_luma_96x96.gray); logged with e2e_skip if neither tool is installed.
# - Full Rust contract suite via e2e_cargo_test with per-fixture CAPLOG ingestion.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_fixtures_jpeg.sh"
e2e_init "cap_fixtures_jpeg" "fss-2h5zq.6" "$@"

MEDIA_DIR="${FSS_E2E_FIXTURE_MEDIA_DIR:-${_E2E_REPO_ROOT}/tests/fixtures/media}"

verify_jpeg_manifest() {
    python3 -B - "$MEDIA_DIR" <<'PY'
import hashlib
import json
import os
import sys

media_dir = sys.argv[1]
jpeg_dir = os.path.join(media_dir, "jpeg")
man_path = os.path.join(jpeg_dir, "fixture_manifest.json")

def unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate manifest key {k}")
        obj[k] = v
    return obj

if os.path.islink(jpeg_dir):
    sys.stderr.write(f"symlinked JPEG fixture directory: {jpeg_dir}\n")
    sys.exit(1)
if os.path.islink(man_path):
    sys.stderr.write(f"symlinked JPEG fixture manifest: {man_path}\n")
    sys.exit(1)
if not os.path.isfile(man_path):
    sys.stderr.write(f"missing JPEG fixture manifest: {man_path}\n")
    sys.exit(1)
try:
    with open(man_path, "r", encoding="utf-8") as fh:
        man = json.load(fh, object_pairs_hook=unique_keys)
except (json.JSONDecodeError, ValueError, OSError) as exc:
    sys.stderr.write(f"invalid JPEG fixture manifest {man_path}: {exc}\n")
    sys.exit(1)
if not isinstance(man, dict):
    sys.stderr.write(f"invalid JPEG fixture manifest root (expected object): {type(man).__name__}\n")
    sys.exit(1)

if man.get("schema") != "fss.jpeg_fixture_manifest.v1":
    sys.stderr.write(f"unexpected schema: {man.get('schema')}\n")
    sys.exit(1)

fixtures = man.get("fixtures")
if not isinstance(fixtures, list) or len(fixtures) != 13:
    sys.stderr.write(f"expected list of 13 JPEG fixtures, found {type(fixtures).__name__} len={len(fixtures) if isinstance(fixtures, list) else 'n/a'}\n")
    sys.exit(1)

verified = []
seen = set()
for entry in fixtures:
    if not isinstance(entry, dict):
        sys.stderr.write("malformed JPEG manifest entry (expected object)\n")
        sys.exit(1)
    fname = entry.get("name", "")
    if not isinstance(fname, str) or not fname or "\x00" in fname or "/" in fname or "\\" in fname or fname in (".", "..") or fname in seen:
        sys.stderr.write(f"invalid or duplicate JPEG fixture name: {fname!r}\n")
        sys.exit(1)
    seen.add(fname)
    fix_path = os.path.join(jpeg_dir, fname)
    if os.path.islink(fix_path) or not os.path.isfile(fix_path):
        sys.stderr.write(f"missing or symlinked committed JPEG fixture: {fname}\n")
        sys.exit(1)
    with open(fix_path, "rb") as fh:
        data = fh.read()
    if not data:
        sys.stderr.write(f"empty JPEG fixture: {fname}\n")
        sys.exit(1)
    actual_sha = hashlib.sha256(data).hexdigest()
    expected_sha = entry.get("file_sha256")
    if not isinstance(expected_sha, str) or actual_sha != expected_sha:
        sys.stderr.write(f"sha256 mismatch for {fname}: expected {expected_sha!r}, got {actual_sha}\n")
        sys.exit(1)
    expected_size = entry.get("file_size")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or len(data) != expected_size:
        sys.stderr.write(f"file_size mismatch for {fname}: expected {expected_size!r}, got {len(data)}\n")
        sys.exit(1)
    if data[:2] != b"\xff\xd8" or data[-2:] != b"\xff\xd9":
        sys.stderr.write(f"missing SOI/EOI framing in {fname}\n")
        sys.exit(1)
    verified.append({"file": fname, "sha256": actual_sha, "file_size": len(data)})

print(json.dumps({"verified_jpeg_count": len(verified), "fixtures": verified}, sort_keys=True))
PY
}

verify_mjpeg_manifest() {
    python3 -B - "$MEDIA_DIR" <<'PY'
import hashlib
import json
import os
import sys

media_dir = sys.argv[1]
mjpeg_dir = os.path.join(media_dir, "mjpeg")
man_path = os.path.join(mjpeg_dir, "fixture_manifest.json")

def unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate manifest key {k}")
        obj[k] = v
    return obj

if os.path.islink(mjpeg_dir):
    sys.stderr.write(f"symlinked MJPEG fixture directory: {mjpeg_dir}\n")
    sys.exit(1)
if os.path.islink(man_path):
    sys.stderr.write(f"symlinked MJPEG fixture manifest: {man_path}\n")
    sys.exit(1)
if not os.path.isfile(man_path):
    sys.stderr.write(f"missing MJPEG fixture manifest: {man_path}\n")
    sys.exit(1)
try:
    with open(man_path, "r", encoding="utf-8") as fh:
        man = json.load(fh, object_pairs_hook=unique_keys)
except (json.JSONDecodeError, ValueError, OSError) as exc:
    sys.stderr.write(f"invalid MJPEG fixture manifest {man_path}: {exc}\n")
    sys.exit(1)
if not isinstance(man, dict):
    sys.stderr.write(f"invalid MJPEG fixture manifest root (expected object): {type(man).__name__}\n")
    sys.exit(1)

if man.get("schema") != "fss.mjpeg_fixture_manifest.v1":
    sys.stderr.write(f"unexpected schema: {man.get('schema')}\n")
    sys.exit(1)

fixtures = man.get("fixtures")
if not isinstance(fixtures, list) or len(fixtures) != 5:
    sys.stderr.write(f"expected list of 5 MJPEG fixtures, found {type(fixtures).__name__} len={len(fixtures) if isinstance(fixtures, list) else 'n/a'}\n")
    sys.exit(1)

verified = []
seen = set()
for entry in fixtures:
    if not isinstance(entry, dict):
        sys.stderr.write("malformed MJPEG manifest entry (expected object)\n")
        sys.exit(1)
    fname = entry.get("name", "")
    if not isinstance(fname, str) or not fname or "\x00" in fname or "/" in fname or "\\" in fname or fname in (".", "..") or fname in seen:
        sys.stderr.write(f"invalid or duplicate MJPEG fixture name: {fname!r}\n")
        sys.exit(1)
    seen.add(fname)
    fix_path = os.path.join(mjpeg_dir, fname)
    if os.path.islink(fix_path) or not os.path.isfile(fix_path):
        sys.stderr.write(f"missing or symlinked committed MJPEG fixture: {fname}\n")
        sys.exit(1)
    with open(fix_path, "rb") as fh:
        data = fh.read()
    actual_sha = hashlib.sha256(data).hexdigest()
    expected_sha = entry.get("file_sha256")
    if not isinstance(expected_sha, str) or actual_sha != expected_sha:
        sys.stderr.write(f"sha256 mismatch for {fname}: expected {expected_sha!r}, got {actual_sha}\n")
        sys.exit(1)
    expected_size = entry.get("file_size")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or len(data) != expected_size:
        sys.stderr.write(f"file_size mismatch for {fname}: expected {expected_size!r}, got {len(data)}\n")
        sys.exit(1)
    frames = entry.get("frames")
    expected_frame_count = entry.get("frame_count")
    if (
        not isinstance(frames, list)
        or isinstance(expected_frame_count, bool)
        or not isinstance(expected_frame_count, int)
        or len(frames) != expected_frame_count
    ):
        sys.stderr.write(f"frame_count mismatch for {fname}: {len(frames) if isinstance(frames, list) else type(frames).__name__} != {expected_frame_count!r}\n")
        sys.exit(1)
    for fr in frames:
        if not isinstance(fr, dict):
            sys.stderr.write(f"malformed frame entry in {fname}\n")
            sys.exit(1)
        off, ln = fr.get("offset"), fr.get("length")
        if (
            isinstance(off, bool)
            or not isinstance(off, int)
            or isinstance(ln, bool)
            or not isinstance(ln, int)
            or off < 0
            or ln < 0
            or off + ln > len(data)
        ):
            sys.stderr.write(f"frame span [{off!r}, {ln!r}] out of bounds for {fname}\n")
            sys.exit(1)
        fsha = hashlib.sha256(data[off : off + ln]).hexdigest()
        expected_fsha = fr.get("frame_sha256")
        if not isinstance(expected_fsha, str) or fsha != expected_fsha:
            sys.stderr.write(f"frame {fr.get('index')} sha256 mismatch in {fname}: expected {expected_fsha!r}, got {fsha}\n")
            sys.exit(1)
    verified.append({"file": fname, "sha256": actual_sha, "file_size": len(data), "frame_count": len(frames)})

print(json.dumps({"verified_mjpeg_count": len(verified), "fixtures": verified}, sort_keys=True))
PY
}

run_lab_oracle_decode() {
    local tool="$1"
    python3 -B - "$_E2E_REPO_ROOT" "$MEDIA_DIR" "$tool" <<'PY'
import hashlib
import json
import math
import os
import subprocess
import sys

repo_root, media_dir, tool = sys.argv[1], sys.argv[2], sys.argv[3]
jpeg_dir = os.path.join(media_dir, "jpeg")
man_path = os.path.join(jpeg_dir, "fixture_manifest.json")
brown_path = os.path.join(repo_root, "crates", "fss-twin", "tests", "fixtures", "brown_luma_96x96.gray")

def unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate manifest key {k}")
        obj[k] = v
    return obj

BROWN_LUMA_SHA256 = "5843ec0250942b9ca4ec0fe68ce80289aa60eaa5d796c6c388a71a59f0438538"

if os.path.islink(jpeg_dir):
    sys.stderr.write(f"symlinked JPEG fixture directory: {jpeg_dir}\n")
    sys.exit(1)
if os.path.islink(man_path):
    sys.stderr.write(f"symlinked JPEG fixture manifest: {man_path}\n")
    sys.exit(1)
if not os.path.isfile(man_path):
    sys.stderr.write(f"missing JPEG fixture manifest: {man_path}\n")
    sys.exit(1)
try:
    with open(man_path, "r", encoding="utf-8") as fh:
        man = json.load(fh, object_pairs_hook=unique_keys)
except (json.JSONDecodeError, ValueError, OSError) as exc:
    sys.stderr.write(f"invalid JPEG fixture manifest {man_path}: {exc}\n")
    sys.exit(1)
if not isinstance(man, dict):
    sys.stderr.write(f"invalid JPEG fixture manifest root (expected object): {type(man).__name__}\n")
    sys.exit(1)
if os.path.islink(brown_path) or not os.path.isfile(brown_path):
    sys.stderr.write(f"missing or symlinked brown_luma_96x96.gray reference: {brown_path}\n")
    sys.exit(1)
with open(brown_path, "rb") as fh:
    brown_src = fh.read()
if len(brown_src) != 96 * 96 or hashlib.sha256(brown_src).hexdigest() != BROWN_LUMA_SHA256:
    sys.stderr.write(
        f"brown_luma_96x96.gray reference corrupted (len={len(brown_src)}, sha256={hashlib.sha256(brown_src).hexdigest()})\n"
    )
    sys.exit(1)

def psnr_db(src: bytes, dec: bytes) -> float:
    if len(src) != len(dec) or not src:
        raise ValueError(f"pixel length mismatch: {len(src)} vs {len(dec)}")
    mse = sum((a - b) ** 2 for a, b in zip(src, dec)) / len(src)
    return 999.0 if mse <= 1e-10 else 10.0 * math.log10((255.0 * 255.0) / mse)

def parse_pnm(raw: bytes, exp_w: int, exp_h: int, exp_ch: int) -> bytes:
    i = 0
    tokens = []
    while len(tokens) < 4 and i < len(raw):
        while i < len(raw) and raw[i] in b" \t\r\n":
            i += 1
        if i < len(raw) and raw[i:i+1] == b"#":
            while i < len(raw) and raw[i:i+1] != b"\n":
                i += 1
            continue
        start = i
        while i < len(raw) and raw[i] not in b" \t\r\n#":
            i += 1
        if i > start:
            tokens.append(raw[start:i])
    expected_magic = b"P5" if exp_ch == 1 else b"P6"
    if len(tokens) != 4 or i >= len(raw) or raw[i] not in b" \t\r\n":
        raise ValueError(f"invalid PNM header tokens={tokens!r} expected=({expected_magic!r}, {exp_w}, {exp_h}, 255)")
    try:
        pw, ph, pmax = int(tokens[1]), int(tokens[2]), int(tokens[3])
    except ValueError as exc:
        raise ValueError(f"non-integer PNM header tokens={tokens!r}") from exc
    if tokens[0] != expected_magic or pw != exp_w or ph != exp_h or pmax != 255:
        raise ValueError(f"invalid PNM header tokens={tokens!r} expected=({expected_magic!r}, {exp_w}, {exp_h}, 255)")
    return raw[i + 1 :]

if man.get("schema") != "fss.jpeg_fixture_manifest.v1":
    sys.stderr.write(f"unexpected schema: {man.get('schema')!r}\n")
    sys.exit(1)
fixtures = man.get("fixtures")
if not isinstance(fixtures, list) or len(fixtures) != 13:
    sys.stderr.write(f"expected list of 13 JPEG fixtures for lab oracle\n")
    sys.exit(1)

observations = []
seen = set()
checked_brown = set()
for entry in fixtures:
    if not isinstance(entry, dict):
        sys.stderr.write("malformed JPEG manifest entry\n")
        sys.exit(1)
    name = entry.get("name", "")
    if not isinstance(name, str) or not name or "\x00" in name or "/" in name or "\\" in name or name in (".", "..") or name in seen:
        sys.stderr.write(f"invalid or duplicate JPEG fixture name: {name!r}\n")
        sys.exit(1)
    seen.add(name)
    w, h, ch = entry.get("width"), entry.get("height"), entry.get("channels")
    if (
        isinstance(w, bool) or not isinstance(w, int) or w <= 0
        or isinstance(h, bool) or not isinstance(h, int) or h <= 0
        or isinstance(ch, bool) or not isinstance(ch, int) or ch not in (1, 3)
    ):
        sys.stderr.write(f"invalid dimensions/channels in manifest for {name}: {(w, h, ch)!r}\n")
        sys.exit(1)
    expected_len = w * h * ch
    fix_path = os.path.join(jpeg_dir, name)
    if os.path.islink(fix_path) or not os.path.isfile(fix_path):
        sys.stderr.write(f"missing or symlinked JPEG fixture before oracle decode: {name}\n")
        sys.exit(1)
    with open(fix_path, "rb") as fh:
        fix_bytes = fh.read()
    expected_size = entry.get("file_size")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or len(fix_bytes) != expected_size:
        sys.stderr.write(f"manifest file_size mismatch before oracle decode on {name}\n")
        sys.exit(1)
    expected_sha = entry.get("file_sha256")
    actual_sha = hashlib.sha256(fix_bytes).hexdigest()
    if not isinstance(expected_sha, str) or actual_sha != expected_sha:
        sys.stderr.write(f"manifest sha256 mismatch before oracle decode on {name}\n")
        sys.exit(1)
    if tool == "djpeg":
        cmd = ["djpeg", "-pnm", fix_path]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            sys.stderr.write(f"djpeg failed on {name}: {proc.stderr.decode(errors='replace')}\n")
            sys.exit(proc.returncode)
        pixels = parse_pnm(proc.stdout, w, h, ch)
    elif tool == "ffmpeg":
        pix_fmt = "gray" if ch == 1 else "rgb24"
        cmd = ["ffmpeg", "-v", "error", "-i", fix_path, "-f", "rawvideo", "-pix_fmt", pix_fmt, "pipe:1"]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            sys.stderr.write(f"ffmpeg failed on {name}: {proc.stderr.decode(errors='replace')}\n")
            sys.exit(proc.returncode)
        pixels = proc.stdout
    else:
        sys.stderr.write(f"unsupported lab oracle tool: {tool!r}\n")
        sys.exit(1)

    if len(pixels) != expected_len:
        sys.stderr.write(f"{tool} decoded {len(pixels)} bytes for {name}, expected {expected_len}\n")
        sys.exit(1)

    obs = {
        "name": name,
        "oracle": tool,
        "width": w,
        "height": h,
        "channels": ch,
        "pixel_sha256": hashlib.sha256(pixels).hexdigest(),
    }
    if name in ("brown_luma_q100.jpg", "brown_luma_qfix.jpg"):
        checked_brown.add(name)
        raw_psnr = psnr_db(brown_src, pixels)
        obs["psnr_db"] = round(raw_psnr, 2)
        raw_thresh = entry.get("psnr_threshold", 30.0)
        if isinstance(raw_thresh, bool) or not isinstance(raw_thresh, (int, float)):
            sys.stderr.write(f"invalid psnr_threshold {raw_thresh!r} for {name}\n")
            sys.exit(1)
        min_psnr = float(raw_thresh)
        if not math.isfinite(min_psnr) or min_psnr < 30.0:
            sys.stderr.write(f"psnr_threshold {min_psnr!r} below 30.0 dB floor on {name}\n")
            sys.exit(1)
        if not math.isfinite(raw_psnr) or raw_psnr < min_psnr:
            sys.stderr.write(f"{tool} PSNR {raw_psnr:.4f} dB < {min_psnr} dB on {name}\n")
            sys.exit(1)
    observations.append(obs)

if checked_brown != {"brown_luma_q100.jpg", "brown_luma_qfix.jpg"}:
    sys.stderr.write(f"missing required brown_luma oracle checks: {sorted(checked_brown)}\n")
    sys.exit(1)

print(json.dumps({"oracle": tool, "decoded_count": len(observations), "observations": observations}, sort_keys=True))
PY
}

e2e_step "jpeg_manifest_verify" -- verify_jpeg_manifest
e2e_expect_exit "jpeg_manifest_verify" 0

e2e_step "mjpeg_manifest_verify" -- verify_mjpeg_manifest
e2e_expect_exit "mjpeg_manifest_verify" 0

if command -v djpeg >/dev/null 2>&1; then
    e2e_step "lab_oracle_decode" -- run_lab_oracle_decode "djpeg"
    e2e_expect_exit "lab_oracle_decode" 0
elif command -v ffmpeg >/dev/null 2>&1; then
    e2e_step "lab_oracle_decode" -- run_lab_oracle_decode "ffmpeg"
    e2e_expect_exit "lab_oracle_decode" 0
else
    e2e_skip "lab_oracle_decode" "neither djpeg nor ffmpeg found in PATH"
fi

_CAP_FIXTURES_JPEG_ROSTER=(
    caplog_jpeg_gray_16x16_flat
    caplog_jpeg_gray_16x16_gradient
    caplog_jpeg_gray_33x17_checkerboard
    caplog_jpeg_brown_luma_q100
    caplog_jpeg_brown_luma_qfix
    caplog_jpeg_rgb_16x16_flat_444
    caplog_jpeg_rgb_16x16_gradient_420
    caplog_jpeg_rgb_33x17_checkerboard_420
    caplog_jpeg_rgb_64x48_colorbars_420
    caplog_jpeg_rgb_64x48_colorbars_444
    caplog_jpeg_rgb_64x48_colorbars_422
    caplog_jpeg_rgb_64x48_restart_ri5
    caplog_jpeg_rgb_64x48_app_com_ffd9
    caplog_jpeg_manifest
    caplog_mjpeg_mjpeg_clean_3frames
    caplog_mjpeg_mjpeg_truncated_last
    caplog_mjpeg_mjpeg_garbage_between_frames
    caplog_mjpeg_mjpeg_zero_length
    caplog_mjpeg_mjpeg_dimension_change
    caplog_mjpeg_manifest
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_FIXTURES_JPEG_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "media_fixture_jpeg_contract"
e2e_summary
