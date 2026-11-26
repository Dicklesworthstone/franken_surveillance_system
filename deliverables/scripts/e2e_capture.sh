#!/bin/sh
# End-to-end: capture a live owner-authorized camera into a deployment, then run the advertised
# pipeline over it (motion watch -> orient). One command, real hardware, no fixtures.
#
#   ./e2e_capture.sh <camera-ip> [seconds]
#
# The cfg comes from /Users/jemanuel/fss-exploit/cfg/<ip>.json (uid/enr/mac); bind_ip is rewritten
# to this host because the stored value goes stale when the interface address changes.
# CAMERA MOVED 2026-11 (DHCP): the original cfgs lived at 192.168.4.23.json (.39, mac
# 80482C525905) and 192.168.4.24.json (.51, mac 80482C4BCF0B). Copies now exist at
# 192.168.4.39.json / 192.168.4.51.json with camera_ip updated; TUTK addressing is by
# uid, so only camera_ip + bind_ip needed the rewrite.
set -eu
IP=${1:?camera ip}
SECS=${2:-30}
ROOT=${ROOT:-/tmp/fss-e2e}
CFG=/tmp/cfg-$(echo "$IP" | tr . _).json
BIN=$(dirname "$0")/../../target/debug

trap 'rm -f "$CFG"' EXIT
umask 077
rm -f "$CFG"
python3 - "$IP" "$CFG" <<'PY'
import json, sys, subprocess
ip, out = sys.argv[1], sys.argv[2]
src = f"/Users/jemanuel/fss-exploit/cfg/{ip}.json"
with open(src, encoding="utf-8") as fh:
    d = json.load(fh)
res = subprocess.run(["ipconfig", "getifaddr", "en1"], capture_output=True, text=True)
bind_ip = res.stdout.strip()
if res.returncode != 0 or not bind_ip:
    sys.stderr.write("error: ipconfig getifaddr en1 returned no bind_ip\n")
    sys.exit(1)
d["bind_ip"] = bind_ip
with open(out, "w", encoding="utf-8") as fh:
    json.dump(d, fh)
PY
chmod 600 "$CFG"

echo "== wait for the P2P listener (a sleeping camera answers nothing)"
i=0
while [ $i -lt 12 ]; do
  if "$BIN/fss-discover" --subnet "$IP/32" --owner-authorized --json 2>/dev/null \
       | grep -q '"adapter": *"Tutk"'; then echo "  listener up"; break; fi
  i=$((i + 1)); sleep 5
done
[ $i -lt 12 ] || echo "  listener never answered; capture will seal nothing"

echo "== capture $IP for ${SECS}s"
"$BIN/fss-capture-tutk" --root "$ROOT" --cfg "$CFG" --secs "$SECS" --owner-authorized > /tmp/e2e-capture.json
cat /tmp/e2e-capture.json

IMP=$(python3 -c "import json;print(json.load(open('/tmp/e2e-capture.json')).get('import_id',''))" 2>/dev/null || true)
[ -n "$IMP" ] || { echo "no import id; capture produced nothing"; exit 1; }

echo "== motion watch"
if "$BIN/fss-event" watch --root "$ROOT" --site e2e --import-id "$IMP" --interpretation ycbcr \
  --zone yard:0,0,640,360 --report-out /tmp/e2e-watch.json > /tmp/e2e-watch.log 2>&1; then
  tail -3 /tmp/e2e-watch.log
else
  echo "  ERROR: fss-event watch failed for $IMP" >&2
  tail -10 /tmp/e2e-watch.log >&2
  exit 1
fi

echo "== orient"
"$BIN/fss" session orient --root "$ROOT" --json > /tmp/e2e-orient.json
head -30 /tmp/e2e-orient.json
