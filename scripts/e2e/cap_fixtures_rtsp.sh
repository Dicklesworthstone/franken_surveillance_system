#!/usr/bin/env bash
# CAP- fixtures RTSP transcript (fss-2h5zq.8): per-file manifest sha256 + no-credential/no-IP
# guard across all 8 committed RTSP transcripts (including rtcp_rsize, sr_absent, and
# get_parameter_keepalive), plus remote contract test execution with CAPLOG ingestion.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_fixtures_rtsp.sh"
e2e_init "cap_fixtures_rtsp" "fss-2h5zq.8" "$@"

FIXTURES=(
    "clean.transcript"
    "auth_required.transcript"
    "interleave_split.transcript"
    "bad_content_length.transcript"
    "session_timeout_header.transcript"
    "rtcp_rsize.transcript"
    "sr_absent.transcript"
    "get_parameter_keepalive.transcript"
)

FIXTURE_MEDIA_DIR="${FSS_E2E_FIXTURE_MEDIA_DIR:-${_E2E_REPO_ROOT}/tests/fixtures/media}"

check_rtsp_fixture() {
    local fname="$1"
    python3 -B - "$FIXTURE_MEDIA_DIR" "$fname" <<'PY'
import hashlib
import ipaddress
import json
import os
import re
import sys

media_dir, fname = sys.argv[1], sys.argv[2]
rtsp_dir = os.path.join(media_dir, "rtsp")
man_path = os.path.join(rtsp_dir, "fixture_manifest.json")
fix_path = os.path.join(rtsp_dir, fname)

def unique_keys(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate manifest key {key}")
        fields[key] = value
    return fields

if os.path.islink(rtsp_dir) or not os.path.isdir(rtsp_dir):
    sys.stderr.write(f"missing or symlinked RTSP fixture directory: {rtsp_dir}\n")
    sys.exit(1)

if os.path.islink(man_path) or not os.path.isfile(man_path):
    sys.stderr.write(f"missing or symlinked RTSP fixture manifest: {man_path}\n")
    sys.exit(1)

try:
    with open(man_path, "r", encoding="utf-8") as f:
        manifest = json.load(f, object_pairs_hook=unique_keys)
except (json.JSONDecodeError, ValueError, OSError) as exc:
    sys.stderr.write(f"invalid RTSP fixture manifest {man_path}: {exc}\n")
    sys.exit(1)

if not isinstance(manifest, dict):
    sys.stderr.write(f"invalid RTSP fixture manifest root (expected object): {type(manifest).__name__}\n")
    sys.exit(1)

if manifest.get("schema") != "fss.media_fixture.manifest.v1":
    sys.stderr.write(f"unexpected RTSP fixture manifest schema: {manifest.get('schema')!r}\n")
    sys.exit(1)

fixtures = manifest.get("fixtures")
if not isinstance(fixtures, list):
    sys.stderr.write("invalid RTSP fixture manifest: fixtures must be a list\n")
    sys.exit(1)

seen_names = set()
for item in fixtures:
    if not isinstance(item, dict):
        sys.stderr.write("invalid RTSP fixture manifest: non-object fixture entry\n")
        sys.exit(1)
    item_name = item.get("name")
    if (
        not isinstance(item_name, str)
        or not item_name
        or "\x00" in item_name
        or "/" in item_name
        or "\\" in item_name
        or item_name in (".", "..")
    ):
        sys.stderr.write(f"invalid RTSP fixture manifest: unsafe fixture name {item_name!r}\n")
        sys.exit(1)
    if item_name in seen_names:
        sys.stderr.write(f"invalid RTSP fixture manifest: duplicate fixture name {item_name!r}\n")
        sys.exit(1)
    seen_names.add(item_name)
    item_path = os.path.join(rtsp_dir, item_name)
    if os.path.islink(item_path) or not os.path.isfile(item_path):
        sys.stderr.write(f"RTSP fixture manifest lists absent or symlinked file: {item_name}\n")
        sys.exit(1)

entries = [e for e in fixtures if e.get("name") == fname]
if len(entries) != 1:
    sys.stderr.write(f"expected 1 manifest entry for {fname}, found {len(entries)}\n")
    sys.exit(1)

entry = entries[0]
if os.path.islink(fix_path) or not os.path.isfile(fix_path):
    sys.stderr.write(f"missing or symlinked RTSP fixture file: {fix_path}\n")
    sys.exit(1)

with open(fix_path, "rb") as f:
    data = f.read()

expected_sha = entry.get("sha256")
actual_sha = hashlib.sha256(data).hexdigest()
if not isinstance(expected_sha, str) or actual_sha != expected_sha:
    sys.stderr.write(f"sha256 mismatch for {fname}: expected {expected_sha!r}, got {actual_sha}\n")
    sys.exit(1)

expected_len = entry.get("byte_len")
if not isinstance(expected_len, int) or isinstance(expected_len, bool) or len(data) != expected_len:
    sys.stderr.write(f"byte_len mismatch for {fname}: expected {expected_len!r}, got {len(data)}\n")
    sys.exit(1)

# No-credential guard: Authorization header must never appear in any fixture.
if re.search(rb"(?i)authorization\s*:", data):
    sys.stderr.write(f"forbidden credential header found in {fname}\n")
    sys.exit(1)

# No IPv4 or IPv6 literals in ASCII text records.
magic = b"#!fss-rtsp-transcript v1\n"
if not data.startswith(magic):
    sys.stderr.write(f"missing magic header in {fname}\n")
    sys.exit(1)

def is_ipv6_token(candidate: str) -> bool:
    cand = candidate.split("%", 1)[0].strip(".")
    if cand.count(":") < 2:
        return False
    bases = [cand]
    if cand.endswith(":") and not cand.endswith("::"):
        bases.append(cand[:-1])
    candidates = []
    for base in bases:
        candidates.append(base)
        last_colon = base.rfind(":")
        if last_colon > 0 and base.count(":") == 8 and base[last_colon + 1 :].isdigit():
            candidates.append(base[:last_colon])
    for item in candidates:
        if item.count(":") < 2:
            continue
        try:
            ipaddress.IPv6Address(item)
            return True
        except ValueError:
            continue
    return False

bracket_re = re.compile(r"\[([^\[\]\s]+)\]")
token_re = re.compile(r"[A-Za-z0-9_:.%]+")

def contains_ipv6_literal(text: str) -> bool:
    for m in bracket_re.finditer(text):
        if is_ipv6_token(m.group(1)):
            return True
    for m in token_re.finditer(text):
        tok = m.group(0)
        if tok.count(":") < 2:
            continue
        if is_ipv6_token(tok):
            return True
        # Walk every single-colon prefix boundary (e.g. a=x:2001:db8::1, sdp:host:2001:db8::1, a=x:::1)
        # without splitting Rust `::` module paths.
        idx = tok.find(":")
        while idx > 0 and idx + 1 < len(tok):
            prev_is_colon = tok[idx - 1] == ":"
            next_is_colon = tok[idx + 1] == ":"
            next_is_double = tok[idx + 1 : idx + 3] == "::"
            if not prev_is_colon and (not next_is_colon or next_is_double):
                if is_ipv6_token(tok[idx + 1 :]):
                    return True
            idx = tok.find(":", idx + 1)
    return False

pos = len(magic)
rec_count = 0
ipv4_re = re.compile(r"(?<![A-Za-z0-9])(?<![A-Za-z0-9]\.)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![A-Za-z0-9]|\.[A-Za-z0-9])")
while pos < len(data):
    if pos + 9 > len(data):
        sys.stderr.write(f"truncated record header in {fname} at {pos}\n")
        sys.exit(1)
    rec_len = int.from_bytes(data[pos + 5 : pos + 9], "big")
    pos += 9
    if pos + rec_len > len(data):
        sys.stderr.write(f"truncated record payload in {fname} at {pos}\n")
        sys.exit(1)
    payload = data[pos : pos + rec_len]
    pos += rec_len
    rec_count += 1
    # Use errors="replace" so non-UTF-8 bytes in interleaved binary+ASCII records never bypass text scans.
    text = payload.decode("utf-8", errors="replace")
    if ipv4_re.search(text):
        sys.stderr.write(f"IPv4 literal found in {fname}\n")
        sys.exit(1)
    if contains_ipv6_literal(text):
        sys.stderr.write(f"IPv6 literal found in {fname}\n")
        sys.exit(1)

expected_records = entry.get("record_count")
if not isinstance(expected_records, int) or isinstance(expected_records, bool) or rec_count != expected_records:
    sys.stderr.write(f"record_count mismatch for {fname}: expected {expected_records!r}, got {rec_count}\n")
    sys.exit(1)

print(json.dumps({
    "file": fname,
    "sha256": actual_sha,
    "byte_len": len(data),
    "record_count": rec_count,
    "auth_header_hits": 0,
    "ipv4_literals": 0,
    "ipv6_literals": 0,
}, sort_keys=True))
PY
}

for fname in "${FIXTURES[@]}"; do
    step="fixture_${fname%.transcript}"
    e2e_step "$step" -- check_rtsp_fixture "$fname"
    e2e_expect_exit "$step" 0
done

_CAP_FIXTURES_RTSP_ROSTER=(
    rtsp_regen_clean
    rtsp_regen_auth_required
    rtsp_regen_interleave_split
    rtsp_regen_bad_content_length
    rtsp_regen_session_timeout_header
    rtsp_regen_rtcp_rsize
    rtsp_regen_sr_absent
    rtsp_regen_get_parameter_keepalive
    rtsp_framing_clean
    rtsp_framing_auth_required
    rtsp_framing_interleave_split
    rtsp_framing_bad_content_length
    rtsp_framing_session_timeout_header
    rtsp_framing_rtcp_rsize
    rtsp_framing_sr_absent
    rtsp_framing_get_parameter_keepalive
    rtsp_security_clean
    rtsp_security_auth_required
    rtsp_security_interleave_split
    rtsp_security_bad_content_length
    rtsp_security_session_timeout_header
    rtsp_security_rtcp_rsize
    rtsp_security_sr_absent
    rtsp_security_get_parameter_keepalive
    rtsp_security_manifest
    rtsp_sdp_clean
    rtsp_sdp_interleave_split
    rtsp_sdp_bad_content_length
    rtsp_sdp_session_timeout_header
    rtsp_sdp_rtcp_rsize
    rtsp_sdp_sr_absent
    rtsp_sdp_get_parameter_keepalive
    rtsp_media_rtcp_clean
    rtsp_media_rtcp_auth_required
    rtsp_media_rtcp_interleave_split
    rtsp_media_rtcp_bad_content_length
    rtsp_media_rtcp_session_timeout_header
    rtsp_media_rtcp_rtcp_rsize
    rtsp_media_rtcp_sr_absent
    rtsp_media_rtcp_get_parameter_keepalive
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_FIXTURES_RTSP_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "media_fixture_rtsp_contract"
e2e_summary
