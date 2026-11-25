#!/bin/sh
# End-to-end over RTSP: prove the provisioned account, capture one bounded session, import it,
# then run the advertised pipeline (motion watch -> orient) over the retained import.
#
#   ./e2e_capture_rtsp.sh <camera-ip> <rtsp-user> <rtsp-password> [pictures]
#
# Prerequisites: the third account is provisioned and the unit has rebooted
# (`tapo_post.py <ip> --rtsp-enable --rtsp-reset`), and `fss-capture-rtsp` /
# `fss-import-rtsp` / `fss-event` / `fss` are built. The account is proven first
# with an authenticated DESCRIBE; a 401 stops here instead of burning a capture.
#
# Both binaries are approval-gated: the script runs the pure plan, reads the
# returned approval, then repeats the exact arguments with it. Nothing is
# rewritten between the two runs.
set -eu
IP=${1:?camera ip}
USER=${2:?rtsp user}
PASS=${3:?rtsp password}
PICS=${4:-300}
WAIT=${WAIT:-5}
ROOT=${ROOT:-/tmp/fss-e2e-rtsp}
SITE=${SITE:-e2e}
BIN=${BIN:-$(cd "$(dirname "$0")/../../target/debug" && pwd)}
HERE=$(cd "$(dirname "$0")" && pwd)
SENSOR=${SENSOR:-tapo-c460}   # override for the Wyze lane: SENSOR=wyze-51
STREAM=stream1
GEN=1
INGRESS=1
SSRC=1
FRAME_TICKS=3600          # 25 pictures/s at the fixed 90000 Hz clock
digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | cut -d' ' -f1
  else
    printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1
  fi
}
ANCHOR=sha256:$(digest fss-e2e-rtsp-anchor)
RECEIVE_CLOCK=sha256:$(digest fss-e2e-rtsp-receive-clock)
TIMING=sha256:$(digest fss-e2e-rtsp-timing)
JOURNAL=sha256:$(digest fss-e2e-rtsp-journal)

[ -x "$BIN/fss-capture-rtsp" ] || { echo "missing $BIN/fss-capture-rtsp (cargo build -p fss-cli)"; exit 1; }

echo "== prove the account (presence + authenticated DESCRIBE)"
"$HERE/tapo_post.py" "$IP" --rtsp-verify --rtsp-user "$USER" --rtsp-pass "$PASS" --wait "$WAIT"

REALM=$("$HERE/tapo_post.py" "$IP" --rtsp-realm) || { echo "no Digest realm"; exit 1; }
echo "  realm: $REALM"

mkdir -p "$ROOT"
CRED=$ROOT/credential
trap 'rm -f "$CRED"' EXIT
umask 077
printf '%s\n%s\n' "$USER" "$PASS" > "$CRED"
chmod 600 "$CRED"

# a failed run leaves its (already created) root behind and --root must be NEW, so each
# attempt takes a fresh suffix instead of dying on ROOT-001
ARCHIVE=""
PINS=""
ATTEMPT_N=0
# --root and --pins are both created by the tool with create(2)-semantics, so neither may
# pre-exist; every attempt takes its own suffix (POSIX /bin/sh has no $RANDOM under set -u)
new_archive() {
  ATTEMPT_N=$((ATTEMPT_N + 1))
  _suffix="$(date +%s)-$$-$ATTEMPT_N"
  ARCHIVE="$ROOT/archive-$_suffix"
  PINS="$ROOT/pins-$_suffix"
}
# --root must NOT pre-exist: storage::open uses DirBuilder::create (not create_dir_all),
# so a pre-made directory fails ERR-CAPTURE-RTSP-ROOT-001 before the socket is even
# opened (measured 2026-11-09). The capture tool creates both with mode 0700; the import
# step below needs $ROOT/deployment, which it makes itself.

capture_args() {
  printf '%s\n' \
    --root "$ARCHIVE" --pins "$PINS" \
    --peer "$IP:554" --authority "$IP:554" \
    --presentation "/$STREAM" --control-root "/$STREAM" \
    --sensor-id "$SENSOR" --stream-id "$STREAM" --generation "$GEN" \
    --ingress "$INGRESS" --ssrc "$SSRC" \
    --anchor "$ANCHOR" --receive-clock "$RECEIVE_CLOCK" \
    --timing-evidence "$TIMING" --journal-id "$JOURNAL" \
    --frame-duration-ticks "$FRAME_TICKS" --stop-after-pictures "$PICS" \
    --owner-authorized yes --plaintext yes --retain-originals yes \
    --credential-file "$CRED" --auth-realm "$REALM"
}

# Wyze rtspd tolerates ONE session per source IP and refuses a second DESCRIBE from the
# same address for a moment; the verify probe above is still warm here (measured
# 2026-11-09: AUTH-REFUSED within ms of a successful verify, 200 when spaced).
sleep "${GAP:-2}"

echo "== plan"
# plan+approve+capture per attempt: --root must be NEW and the approval binds the args,
# so a retry has to re-plan against its own fresh root rather than replay a stale digest
attempt() {
  rm -f "$ROOT/capture.jsonl"
  new_archive
  echo "  root: $ARCHIVE"
  # shellcheck disable=SC2046
  "$BIN/fss-capture-rtsp" $(capture_args) > "$ROOT/capture-plan.json"
  APPROVAL=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["approval"])' \
    "$ROOT/capture-plan.json")
  echo "  approval: $APPROVAL"
  # shellcheck disable=SC2046
  "$BIN/fss-capture-rtsp" $(capture_args) --approve "$APPROVAL" > "$ROOT/capture.jsonl"
}

echo "== capture $PICS pictures"
if ! attempt; then
  echo "  capture failed — one retry after a gap"
  sleep 3
  attempt || true
fi

echo "== import every durable window"
RECEIVE_NS=$(python3 -c 'import time;print(time.time_ns())')
IMPORTS=""
python3 - "$ROOT/capture.jsonl" > "$ROOT/windows.txt" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    try:
        rec = json.loads(line)
    except ValueError:
        continue
    if rec.get("kind") == "window_durable":
        print(rec["slot"], rec["root"])
PY
[ -s "$ROOT/windows.txt" ] || { echo "no durable window; capture produced nothing"; exit 1; }

while read -r SLOT WROOT; do
  import_args() {
    printf '%s\n' \
      --archive "$ARCHIVE" --root "$ROOT/deployment" --site "$SITE" --codec avc \
      --window-slot "$SLOT" --window-root "$WROOT" \
      --sensor-id "$SENSOR" --stream-id "$STREAM" --generation "$GEN" \
      --anchor "$ANCHOR" --receive-clock "$RECEIVE_CLOCK" \
      --receive-time-ns "$RECEIVE_NS" \
      --owner-authorized yes --read-originals yes --retain-originals yes
  }
  # shellcheck disable=SC2046
  "$BIN/fss-import-rtsp" $(import_args) > "$ROOT/import-plan-$SLOT.json"
  IAPPROVAL=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["approval_digest"])' \
    "$ROOT/import-plan-$SLOT.json")
  # shellcheck disable=SC2046
  "$BIN/fss-import-rtsp" $(import_args) --approve "$IAPPROVAL" > "$ROOT/import-$SLOT.json"
  ID=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["import_identity"])' \
    "$ROOT/import-$SLOT.json")
  echo "  imported $SLOT -> $ID"
  IMPORTS="$IMPORTS $ID"
done < "$ROOT/windows.txt"

echo "== motion watch"
WATCH_FAILS=0
for ID in $IMPORTS; do
  TAG=$(echo "$ID" | cut -c8-19)
  if "$BIN/fss-event" watch --root "$ROOT/deployment" --site "$SITE" --import-id "$ID" \
    --interpretation ycbcr --zone yard:0,0,640,360 \
    --report-out "$ROOT/watch-$TAG.json" \
    > "$ROOT/watch-$TAG.log" 2>&1; then
    tail -3 "$ROOT/watch-$TAG.log"
  else
    echo "  ERROR: fss-event watch failed for $ID" >&2
    tail -10 "$ROOT/watch-$TAG.log" >&2
    WATCH_FAILS=$((WATCH_FAILS + 1))
  fi
done
[ "$WATCH_FAILS" -eq 0 ] || { echo "FATAL: $WATCH_FAILS watch invocation(s) failed" >&2; exit 1; }

echo "== orient"
"$BIN/fss" session orient --root "$ROOT/deployment" --json > "$ROOT/orient.json"
head -30 "$ROOT/orient.json"
