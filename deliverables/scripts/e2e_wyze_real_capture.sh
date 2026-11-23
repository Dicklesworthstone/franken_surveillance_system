#!/bin/bash
# End-to-end real-hardware capture from Wyze Cam v4 into FSS through the single-session RTSP bridge.
#
#   ./e2e_wyze_real_capture.sh <camera-ip> <upstream-cred-file> [pictures]
#
# Pipeline exercised (zero mocks, real live camera footage):
#   Wyze Cam v4 (:554 SmolRTSP, 1 conn/IP, in-band SPS/PPS)
#     -> wyze_rtsp_bridge.py (1 upstream conn, verbatim RTP, real observed sprop-parameter-sets,
#        SHA-256 Digest downstream, audio discarded per GOAL-009)
#     -> fss-capture-rtsp (plan -> approve -> live bounded capture, durable window custody)
#     -> fss-import-rtsp  (plan -> approve -> source-verified import into deployment)
#     -> fss-event watch  (pure-Rust H.264 decode + motion/coverage report over retained import)
#     -> fss session orient --json (SituationFrame + coverage + provenance inspection)
#   Plus negative control (RUN_GAP_TEST=1): drops the bridge mid-capture and asserts explicit
#   shortfall / EOF termination with zero silent continuity.
set -euo pipefail

CAM_IP="${1:?camera ip (e.g. 192.168.4.51)}"
UP_CRED="${2:?path to 0600 upstream credential file (user LF pass LF)}"
PICS="${3:-60}"
RUN_GAP_TEST="${RUN_GAP_TEST:-1}"
SENSOR="${SENSOR:-wyze-$(echo "$CAM_IP" | awk -F. '{print $4}')}"
STREAM="${STREAM:-stream1}"
SITE="${SITE:-home-lab}"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-18554}"
ROOT="${ROOT:-/tmp/fss-e2e-wyze-${SENSOR}-$(date +%Y%m%dT%H%M%SZ)}"
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -z "${BIN:-}" ]; then
  REPO_ROOT="$(cd "$HERE/../.." && pwd)"
  if [ -x "$REPO_ROOT/target/rch-camera-bins/fss-capture-rtsp" ]; then
    BIN="$REPO_ROOT/target/rch-camera-bins"
  elif [ -x "$REPO_ROOT/target/debug/fss-capture-rtsp" ]; then
    BIN="$REPO_ROOT/target/debug"
  elif [ -x "${CARGO_TARGET_DIR:-/data/cargo-targets}/debug/fss-capture-rtsp" ]; then
    BIN="${CARGO_TARGET_DIR:-/data/cargo-targets}/debug"
  else
    BIN="$REPO_ROOT/target/debug"
  fi
fi
FSS_BIN="${FSS_BIN:-}"
if [ -z "$FSS_BIN" ]; then
  if [ -x "$BIN/fss" ]; then
    FSS_BIN="$BIN/fss"
  elif [ -x "${CARGO_TARGET_DIR:-/data/cargo-targets}/debug/fss" ]; then
    FSS_BIN="${CARGO_TARGET_DIR:-/data/cargo-targets}/debug/fss"
  else
    FSS_BIN="$BIN/fss"
  fi
fi

sha256_str() {
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s' "$1" | sha256sum | awk '{print $1}'
  else
    printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
  fi
}

for b in fss-capture-rtsp fss-import-rtsp fss-event; do
  [ -x "$BIN/$b" ] || { echo "FATAL: missing binary $BIN/$b"; exit 1; }
done
[ -x "$FSS_BIN" ] || { echo "FATAL: missing binary $FSS_BIN"; exit 1; }
[ -r "$UP_CRED" ] || { echo "FATAL: unreadable upstream cred file $UP_CRED"; exit 1; }

mkdir -p "$ROOT"
umask 077
DN_CRED="$ROOT/bridge.cred"
DN_PASS="$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
printf 'fssbridge\n%s\n' "$DN_PASS" > "$DN_CRED"
chmod 600 "$DN_CRED"
unset DN_PASS

STATUS_JSON="$ROOT/bridge_status.json"
BRIDGE_LOG="$ROOT/bridge.log"
BRIDGE_PID=""
cleanup() {
  if [ -n "$BRIDGE_PID" ] && kill -0 "$BRIDGE_PID" 2>/dev/null; then
    kill "$BRIDGE_PID" 2>/dev/null || true
    wait "$BRIDGE_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "== 1. Start single-session Wyze RTSP bridge -> $CAM_IP:554/$STREAM (listen $LISTEN_HOST:$LISTEN_PORT) =="
python3 "$HERE/wyze_rtsp_bridge.py" \
  --upstream-host "$CAM_IP" --upstream-port 554 --upstream-path "/$STREAM" \
  --upstream-cred-file "$UP_CRED" \
  --listen-host "$LISTEN_HOST" --listen-port "$LISTEN_PORT" --listen-path "/$STREAM" \
  --downstream-cred-file "$DN_CRED" --downstream-realm fss-bridge \
  --status-file "$STATUS_JSON" > "$BRIDGE_LOG" 2>&1 &
BRIDGE_PID=$!

READY=0
for _ in $(seq 1 40); do
  if [ -s "$STATUS_JSON" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("ready") else 1)' "$STATUS_JSON" 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.5
done
[ "$READY" = 1 ] || { echo "FATAL: bridge never observed real SPS/PPS from $CAM_IP"; cat "$BRIDGE_LOG"; exit 1; }
echo "  bridge ready:"
cat "$STATUS_JSON"

ANCHOR="sha256:$(sha256_str "fss-e2e-wyze-anchor-$SENSOR")"
RECEIVE_CLOCK="sha256:$(sha256_str "fss-e2e-wyze-clock-$SENSOR")"
TIMING="sha256:$(sha256_str "fss-e2e-wyze-timing-$SENSOR")"
JOURNAL="sha256:$(sha256_str "fss-e2e-wyze-journal-$SENSOR")"

ARCHIVE="$ROOT/archive-run1"
PINS="$ROOT/pins-run1"
build_capture_args() {
  CAPTURE_ARGS=(
    --root "$1" --pins "$2"
    --peer "$LISTEN_HOST:$LISTEN_PORT" --authority "$LISTEN_HOST:$LISTEN_PORT"
    --presentation "/$STREAM" --control-root "/$STREAM"
    --sensor-id "$SENSOR" --stream-id "$STREAM" --generation "$3"
    --ingress 1 --ssrc auto
    --anchor "$ANCHOR" --receive-clock "$RECEIVE_CLOCK"
    --timing-evidence "$TIMING" --journal-id "$JOURNAL"
    --frame-duration-ticks 4500 --source-duration-max-ticks 18000 --source-no-reorder yes
    --stop-after-pictures "$4"
    --owner-authorized yes --plaintext yes --retain-originals yes
    --credential-file "$DN_CRED" --auth-realm fss-bridge
  )
}

echo "== 2. Pure plan + approved real capture ($PICS pictures) via fss-capture-rtsp =="
build_capture_args "$ARCHIVE" "$PINS" 1 "$PICS"
"$BIN/fss-capture-rtsp" "${CAPTURE_ARGS[@]}" > "$ROOT/capture-plan.json"
APPROVAL=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["approval"])' "$ROOT/capture-plan.json")
echo "  approval: $APPROVAL"
"$BIN/fss-capture-rtsp" "${CAPTURE_ARGS[@]}" --approve "$APPROVAL" > "$ROOT/capture.jsonl"

echo "== 3. Durable windows captured =="
python3 - "$ROOT/capture.jsonl" > "$ROOT/windows.txt" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    try:
        rec = json.loads(line)
    except ValueError:
        continue
    if rec.get("kind") == "window_durable":
        d = rec.get("detail", rec)
        print(d["slot"], d["root"], d.get("pictures", "?"))
PY
cat "$ROOT/windows.txt"
[ -s "$ROOT/windows.txt" ] || { echo "FATAL: no durable windows captured"; cat "$ROOT/capture.jsonl"; exit 1; }

echo "== 4. Source-preserving import via fss-import-rtsp =="
RECEIVE_NS=$(python3 -c 'import time; print(time.time_ns())')
IMPORTS=()
while read -r SLOT WROOT _WPICS; do
  IMPORT_ARGS=(
    --archive "$ARCHIVE" --root "$ROOT/deployment" --site "$SITE" --codec avc
    --window-slot "$SLOT" --window-root "$WROOT"
    --sensor-id "$SENSOR" --stream-id "$STREAM" --generation 1
    --anchor "$ANCHOR" --receive-clock "$RECEIVE_CLOCK"
    --receive-time-ns "$RECEIVE_NS"
    --owner-authorized yes --read-originals yes --retain-originals yes
  )
  "$BIN/fss-import-rtsp" "${IMPORT_ARGS[@]}" > "$ROOT/import-plan-$SLOT.json"
  IAPP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["approval_digest"])' "$ROOT/import-plan-$SLOT.json")
  "$BIN/fss-import-rtsp" "${IMPORT_ARGS[@]}" --approve "$IAPP" > "$ROOT/import-$SLOT.json"
  ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["import_identity"])' "$ROOT/import-$SLOT.json")
  echo "  imported window slot=$SLOT root=$WROOT -> import_id=$ID"
  IMPORTS+=("$ID")
done < "$ROOT/windows.txt"

echo "== 5. Pure-Rust H.264 decode + watch + retain CoverageWitness over retained real footage =="
WATCH_FAILS=0
for ID in "${IMPORTS[@]}"; do
  TAG=$(echo "$ID" | cut -c8-19)
  set +e
  "$BIN/fss-event" watch --root "$ROOT/deployment" --site "$SITE" --import-id "$ID" \
    --interpretation ycbcr --pixel-threshold 24 --min-region-pixels 64 \
    --zone yard:0,0,640,360 \
    --report-out "$ROOT/watch-$TAG.json" > "$ROOT/watch-$TAG.log" 2>&1
  WRC=$?
  set -e
  if [ "$WRC" -eq 0 ] && [ -s "$ROOT/watch-$TAG.json" ]; then
    COV_APP=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("coverage",{}).get("approval_digest",""))' "$ROOT/watch-$TAG.json")
    FRAMES=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("frames_decoded",0))' "$ROOT/watch-$TAG.json")
    echo "  watch $ID: rc=0 frames_decoded=$FRAMES coverage_approval=$COV_APP"
    if [ -n "$COV_APP" ]; then
      "$BIN/fss-event" watch --root "$ROOT/deployment" --site "$SITE" --import-id "$ID" \
        --interpretation ycbcr --pixel-threshold 24 --min-region-pixels 64 \
        --zone yard:0,0,640,360 --retain-coverage "$COV_APP" \
        --report-out "$ROOT/watch-$TAG-retained.json" > "$ROOT/watch-$TAG-retain.log" 2>&1
      COV_STATUS=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("coverage",{}).get("coverage_status",""))' "$ROOT/watch-$TAG-retained.json")
      echo "    coverage retained: status=$COV_STATUS"
    fi
  else
    echo "  watch $ID (rc=$WRC):"
    tail -n 10 "$ROOT/watch-$TAG.log"
    WATCH_FAILS=$((WATCH_FAILS + 1))
  fi
done
echo "  watch_failures=$WATCH_FAILS"
[ "$WATCH_FAILS" -eq 0 ] || { echo "FATAL: $WATCH_FAILS fss-event watch invocation(s) failed"; exit 1; }

echo "== 6. Orient SituationFrame & CoverageWitness =="
"$FSS_BIN" session orient --root "$ROOT/deployment" --json > "$ROOT/orient.json"
head -n 40 "$ROOT/orient.json"
echo "  bridge telemetry (video-only GOAL-009 audit):"
cat "$STATUS_JSON"

if [ "$RUN_GAP_TEST" = 1 ]; then
  echo "== 7. Negative test: drop upstream bridge mid-capture -> assert explicit shortfall (NO silent continuity) =="
  GAP_ARCH="$ROOT/archive-gap"
  GAP_PINS="$ROOT/pins-gap"
  build_capture_args "$GAP_ARCH" "$GAP_PINS" 2 400
  "$BIN/fss-capture-rtsp" "${CAPTURE_ARGS[@]}" > "$ROOT/gap-plan.json"
  GAPP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["approval"])' "$ROOT/gap-plan.json")
  set +e
  "$BIN/fss-capture-rtsp" "${CAPTURE_ARGS[@]}" --approve "$GAPP" > "$ROOT/gap-capture.jsonl" 2> "$ROOT/gap-capture.err" &
  CAP_PID=$!
  for _ in $(seq 1 20); do
    if [ -s "$STATUS_JSON" ] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("active_clients", 0) >= 1 else 1)' "$STATUS_JSON" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  sleep 1
  echo "  simulating mid-stream camera disconnect (stopping bridge pid=$BRIDGE_PID)"
  kill "$BRIDGE_PID" 2>/dev/null || true
  wait "$BRIDGE_PID" 2>/dev/null || true
  BRIDGE_PID=""
  wait "$CAP_PID"
  GAP_RC=$?
  set -e
  echo "  gap-capture exit code=$GAP_RC (expected non-zero shortfall/interruption, NOT silent success)"
  tail -n 5 "$ROOT/gap-capture.jsonl" "$ROOT/gap-capture.err"
  [ "$GAP_RC" -ne 0 ] || { echo "FATAL: gap capture exited 0 despite mid-stream drop!"; exit 1; }
fi

echo "== E2E REAL WYZE CAPTURE COMPLETE (artifacts in $ROOT) =="
