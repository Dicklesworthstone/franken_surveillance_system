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

if man.get("schema") != "fss.jpeg_fixture_manifest.v1":
    sys.stderr.write(f"unexpected schema: {man.get('schema')!r}\n")
    sys.exit(1)
fixtures = man.get("fixtures")
if not isinstance(fixtures, list) or len(fixtures) != 13:
    sys.stderr.write("expected list of 13 JPEG fixtures for djpeg oracle\n")
    sys.exit(1)

observations = []
seen = set()
for entry in fixtures:
    if not isinstance(entry, dict):
        sys.stderr.write("malformed JPEG manifest entry\n")
        sys.exit(1)
    name = entry.get("name", "")
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name in (".", "..") or name in seen:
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
    with open(fix_path, "rb") as fh:
        fix_bytes = fh.read()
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
