#!/usr/bin/env bash
# scripts/e2e/cap_decode_jpeg.sh
# End-to-end verification for CAP- DECODE baseline JPEG contract suite (fss-2h5zq.40).
# Strictly conforms to the CAP- E2E harness specification and scripts/e2e/lib.sh.
#
# Verifies:
# - Optional lab oracle observation via djpeg across all 13 committed JPEG fixtures
#   (logged with e2e_skip if djpeg is not installed, never pass).
# - Full Rust baseline JPEG decode contract suite via e2e_cargo_test with per-fixture
#   dims/PSNR/golden-digest, IDCT basis, 33x17 luma, and negative-vector CAPLOG ingestion.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_decode_jpeg.sh"
e2e_init "cap_decode_jpeg" "fss-2h5zq.40" "$@"

MEDIA_DIR="${FSS_E2E_FIXTURE_MEDIA_DIR:-${_E2E_REPO_ROOT}/tests/fixtures/media}"

run_djpeg_oracle() {
    python3 -B - "$_E2E_REPO_ROOT" "$MEDIA_DIR" <<'PY'
import hashlib
import json
import math
import os
import subprocess
import sys

repo_root, media_dir = sys.argv[1], sys.argv[2]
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
        raise ValueError(f"invalid PNM header tokens={tokens!r}")
    try:
        pw, ph, pmax = int(tokens[1]), int(tokens[2]), int(tokens[3])
    except ValueError as exc:
        raise ValueError(f"non-integer PNM header tokens={tokens!r}") from exc
    if tokens[0] != expected_magic or pw != exp_w or ph != exp_h or pmax != 255:
        raise ValueError(f"invalid PNM header tokens={tokens!r}")
    return raw[i + 1 :]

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

if man.get("schema") != "fss.jpeg_fixture_manifest.v1":
    sys.stderr.write(f"unexpected schema: {man.get('schema')!r}\n")
    sys.exit(1)
fixtures = man.get("fixtures")
if not isinstance(fixtures, list) or len(fixtures) != 13:
    sys.stderr.write("expected list of 13 JPEG fixtures for djpeg oracle\n")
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
    fix_path = os.path.join(jpeg_dir, name)
    if os.path.islink(fix_path) or not os.path.isfile(fix_path):
        sys.stderr.write(f"missing or symlinked JPEG fixture before djpeg decode: {name}\n")
        sys.exit(1)
    with open(fix_path, "rb") as fh:
        fix_bytes = fh.read()
    expected_size = entry.get("file_size")
    if isinstance(expected_size, bool) or not isinstance(expected_size, int) or len(fix_bytes) != expected_size:
        sys.stderr.write(f"manifest file_size mismatch before djpeg decode on {name}\n")
        sys.exit(1)
    expected_sha = entry.get("file_sha256")
    if not isinstance(expected_sha, str) or hashlib.sha256(fix_bytes).hexdigest() != expected_sha:
        sys.stderr.write(f"manifest sha256 mismatch before djpeg decode on {name}\n")
        sys.exit(1)
    proc = subprocess.run(["djpeg", "-pnm", fix_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(f"djpeg failed on {name}: {proc.stderr.decode(errors='replace')}\n")
        sys.exit(proc.returncode)
    pixels = parse_pnm(proc.stdout, w, h, ch)
    if len(pixels) != w * h * ch:
        sys.stderr.write(f"djpeg decoded {len(pixels)} bytes for {name}, expected {w * h * ch}\n")
        sys.exit(1)
    obs = {
        "name": name,
        "dims": [h, w, ch],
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
            sys.stderr.write(f"djpeg PSNR {raw_psnr:.4f} dB < {min_psnr} dB on {name}\n")
            sys.exit(1)
    observations.append(obs)

if checked_brown != {"brown_luma_q100.jpg", "brown_luma_qfix.jpg"}:
    sys.stderr.write(f"missing required brown_luma oracle checks: {sorted(checked_brown)}\n")
    sys.exit(1)

print(json.dumps({"oracle": "djpeg", "decoded_count": len(observations), "observations": observations}, sort_keys=True))
PY
}

if command -v djpeg >/dev/null 2>&1; then
    e2e_step "lab_oracle_djpeg" -- run_djpeg_oracle
    e2e_expect_exit "lab_oracle_djpeg" 0
else
    e2e_skip "lab_oracle_djpeg" "djpeg not found in PATH"
fi

_CAP_DECODE_JPEG_ROSTER=(
    decode_gray_16x16_flat
    decode_gray_16x16_gradient
    decode_gray_33x17_checkerboard
    decode_brown_luma_q100
    decode_brown_luma_qfix
    decode_rgb_16x16_flat_444
    decode_rgb_16x16_gradient_420
    decode_rgb_33x17_checkerboard_420
    decode_rgb_64x48_colorbars_420
    decode_rgb_64x48_colorbars_444
    decode_rgb_64x48_colorbars_422
    decode_rgb_64x48_restart_ri5
    decode_rgb_64x48_app_com_ffd9
    decode_idct_basis_reference
    decode_rgb_33x17_luma
    decode_neg_invalid_header
    decode_neg_limits
    decode_neg_unsupported_processes
    decode_neg_truncation_128
    decode_neg_fuzz_10k
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_DECODE_JPEG_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "decode_jpeg_contract"
e2e_summary
