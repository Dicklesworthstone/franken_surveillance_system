#!/bin/sh
# Post-flash identity check for one unit. Stock answers 443/554 with the vendor stack and reports
# firmware_ver in its cloud registration; Thingino answers SSH and an ONVIF/RTSP surface with no
# cloud registration at all.
#   ./wyze_postflash_check.sh 192.168.4.23
set -u
IP=${1:?ip}
echo "== ping"
if [ "$(uname -s)" = "Darwin" ]; then
  ping -c 2 -W 1000 "$IP" >/dev/null 2>&1 && echo reachable || echo unreachable
else
  ping -c 2 -W 1 "$IP" >/dev/null 2>&1 && echo reachable || echo unreachable
fi
echo "== ports"
for p in 22 80 443 554 8554 8080; do
  if [ "$(uname -s)" = "Darwin" ]; then
    nc -z -G 2 "$IP" "$p" 2>/dev/null && echo "$p open" || echo "$p closed"
  else
    nc -z -w 2 "$IP" "$p" 2>/dev/null && echo "$p open" || echo "$p closed"
  fi
done
echo "== ssh banner"
timeout 4 nc "$IP" 22 2>/dev/null | head -1
echo "== rtsp options"
printf 'OPTIONS rtsp://%s:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n' "$IP" | timeout 4 nc "$IP" 554 2>/dev/null | head -3
