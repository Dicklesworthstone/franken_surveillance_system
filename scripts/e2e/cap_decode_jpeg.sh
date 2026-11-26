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
    python3 -B - "$MEDIA_DIR" <<'PY'
import hashlib
import json
import os
import subprocess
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
    if (
        len(tokens) != 4
        or tokens[0] != expected_magic
        or int(tokens[1]) != exp_w
        or int(tokens[2]) != exp_h
        or int(tokens[3]) != 255
        or i >= len(raw)
        or raw[i] not in b" \t\r\n"
    ):
        raise ValueError(f"invalid PNM header tokens={tokens!r}")
    return raw[i + 1 :]

with open(man_path, "r", encoding="utf-8") as fh:
    man = json.load(fh, object_pairs_hook=unique_keys)

observations = []
for entry in man["fixtures"]:
    name = entry["name"]
    w, h, ch = int(entry["width"]), int(entry["height"]), int(entry["channels"])
    fix_path = os.path.join(jpeg_dir, name)
    proc = subprocess.run(["djpeg", "-pnm", fix_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(f"djpeg failed on {name}: {proc.stderr.decode(errors='replace')}\n")
        sys.exit(proc.returncode)
    pixels = parse_pnm(proc.stdout, w, h, ch)
    if len(pixels) != w * h * ch:
        sys.stderr.write(f"djpeg decoded {len(pixels)} bytes for {name}, expected {w * h * ch}\n")
        sys.exit(1)
    observations.append(
        {
            "name": name,
            "dims": [h, w, ch],
            "pixel_sha256": hashlib.sha256(pixels).hexdigest(),
        }
    )

print(json.dumps({"oracle": "djpeg", "decoded_count": len(observations), "observations": observations}, sort_keys=True))
PY
}

if command -v djpeg >/dev/null 2>&1; then
    e2e_step "lab_oracle_djpeg" -- run_djpeg_oracle
    e2e_expect_exit "lab_oracle_djpeg" 0
else
    e2e_skip "lab_oracle_djpeg" "djpeg not found in PATH"
fi

e2e_cargo_test "fss-reference" "decode_jpeg_contract"
e2e_summary
