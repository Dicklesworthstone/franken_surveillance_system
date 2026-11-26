#!/usr/bin/env python3
"""fleet_status.py — the liberation control plane's read side.

One command answers "what state is every camera in, right now, and what is
broken" — replacing the per-session ritual of grepping launchctl, pf, ports,
ARP, and six log files (the 2026-11-06 outage took hours because that ritual
was manual and unpracticed).

    fleet_status.py              # status table for every camera in registry.yaml
    fleet_status.py --json       # machine form for other tools
    fleet_status.py --gate       # exit nonzero if any plane is DOWN (pre-session gate)

Planes checked per camera: presence (ARP/ping), vector state (mitm/rooted/fss),
proofs (latest RootProof per vector), waits (open wait from the ledger).
Fleet planes: broker :8883, forge :443/:8443, backup 444-449, tftp :69,
pf rdr count, plist doctor (cached), launchd duplicate labels, rtsp watch,
and every camera-lane watcher job (a dead watcher is invisible otherwise).

Read-only: this NEVER mutates. Convergence (the write side) is a separate
reviewed change; status first, always.
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from registry import load, arp_table, ping_probe, norm_mac  # noqa: E402

PROOFS = os.path.normpath(os.path.join(HERE, "..", "proofs"))
WAITS = "/var/lib/fss-telemetry/waits.jsonl"


# Camera-lane watchers. Each one was running as an unsupervised nohup at some point and
# one (the RTSP watcher) sat four days on an address its fleet did not contain; a plane
# per job is the only way that death is visible.
WATCHERS = (
    "com.jeffreyemanuel.c460-fire",
    "com.jeffreyemanuel.c460-burst-daemon",
    "com.jeffreyemanuel.c660-sweep",
    "com.jeffreyemanuel.c660-tftp",
    "com.jeffreyemanuel.c660-convert",
    "com.jeffreyemanuel.owlet-relay-watch",
    "com.jeffreyemanuel.yi-listener",
    "com.jeffreyemanuel.wyze-rtsp-watch",
)


def sh(cmd, timeout=15):
    shell = "/bin/zsh" if os.path.exists("/bin/zsh") else "/bin/sh"
    try:
        r = subprocess.run([shell, "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (subprocess.TimeoutExpired, OSError):
        return 1, ""


def _md5_file(path):
    h = hashlib.md5()
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def check_tapo_images(chain_path=None, fw_dirs=None):
    """Verify EVERY pinned Tapo family image (both c460 and c660) against its MD5."""
    if chain_path is None:
        chain_path = os.path.join(HERE, "tapo_flash_chain.sh")
    if fw_dirs is None:
        fw_dirs = (
            os.path.normpath(os.path.join(HERE, "..", "firmware")),
            os.path.expanduser("~/fss-exploit/fw"),
        )
    try:
        with open(chain_path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return False
    # Parse paired IMG_*/MD5_* pins per line so c460 and c660 do not overwrite each other.
    pairs = re.findall(r"IMG_(ROOTFS|KERNEL)=([^;\s]+)\s*;\s*MD5_\1=([0-9a-fA-F]{32})", text)
    if not pairs:
        return False
    for _kind, filename, want in pairs:
        found = None
        for d in fw_dirs:
            cand = os.path.join(d, filename)
            if os.path.isfile(cand):
                found = cand
                break
        if found is None or _md5_file(found).lower() != want.lower():
            return False
    return True


def plane_is_healthy(name, val):
    """Single source of truth for display marks and --gate exit status (fail-closed)."""
    if name == "launchd-duplicates":
        return isinstance(val, list) and len(val) == 0
    if isinstance(val, bool):
        return val is True
    if isinstance(val, int):
        return val > 0
    return False


def read_plist_doctor_plane(cache="/tmp/plist_doctor_cache.json", doctor_script=None, max_age=900, now=None):
    """Run/read cached plist_doctor.sh status; fail closed if an expired cache fails to refresh."""
    if doctor_script is None:
        doctor_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plist_doctor.sh")
    cur_now = time.time() if now is None else now
    try:
        age = cur_now - os.path.getmtime(cache)
    except OSError:
        age = 1e9
    if age < 0 or age > max_age:
        refreshed = False
        tmp_cache = f"{cache}.tmp.{os.getpid()}"
        try:
            proc = subprocess.run(
                ["bash", doctor_script, "--json"],
                capture_output=True, text=True, timeout=60,
            )
            if proc.stdout.strip():
                doc = json.loads(proc.stdout)
                if isinstance(doc, dict):
                    with open(tmp_cache, "w", encoding="utf-8") as fh:
                        fh.write(proc.stdout)
                    os.replace(tmp_cache, cache)
                    refreshed = True
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass
        finally:
            if os.path.exists(tmp_cache):
                try:
                    os.unlink(tmp_cache)
                except OSError:
                    pass
        if not refreshed:
            msg = "stale cache (doctor refresh failed)" if os.path.exists(cache) else "no cache (doctor not yet run)"
            return msg, ""
    try:
        with open(cache, encoding="utf-8") as fh:
            doc = json.load(fh)
        if not isinstance(doc, dict):
            return "corrupt cache (doctor output not an object)", ""
        f_ = doc.get("findings", 1)
        ok = isinstance(f_, int) and not isinstance(f_, bool) and f_ == 0
        return ok, f"{f_} findings / {doc.get('checked', '?')} plists"
    except (json.JSONDecodeError, OSError):
        return "no cache (doctor not yet run)", ""


def forge_serving(port, secs=6):
    """A wedged forge still accepts TCP — the :443 one did on 2026-11-09 and every port
    check called it green while nothing was served. Ask for a real response."""
    code = sh(f"curl -sk -o /dev/null -w '%{{http_code}}' --max-time {secs} https://127.0.0.1:{port}/")[1]
    return code.strip() == "200"


def port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


PLANE_DETAILS = {}


def fleet_planes():
    PLANE_DETAILS.clear()
    planes = {}
    planes["broker:8883"] = port_open(8883)
    planes["forge:443"] = forge_serving(443)
    planes["forge:8443"] = forge_serving(8443)
    planes["backup:444-449"] = all(port_open(p) for p in range(444, 450))
    # session-lineage quirk (see registry.py): netstat under this harness's
    # python returns 0 lines; port_open sockets are lineage-independent, so
    # every check that CAN be a socket probe IS one.
    # UDP has no connect probe; a real RRQ round-trip is the honest check.
    probe_path = f"/tmp/tftp/fleet_probe_{os.getpid()}_{int(time.time())}.txt"
    try:
        marker = os.path.basename(probe_path)
        with open(probe_path, "w") as f:
            f.write("probe")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as t:
            t.settimeout(3)
            # RRQ: opcode 1, filename, mode netascii
            t.sendto(b"\x00\x01" + marker.encode() + b"\x00netascii\x00", ("192.168.4.160", 69))
            data, _ = t.recvfrom(600)
        planes["tftp:69"] = data[0:1] == b"\x00" and data[1:2] == b"\x03"  # DATA packet
    except (OSError, IndexError):
        planes["tftp:69"] = False
    finally:
        try:
            os.unlink(probe_path)
        except OSError:
            pass
    _, out = sh("sudo -n pfctl -a fss -s nat 2>/dev/null | grep -c rdr")
    planes["pf-rdr"] = int(out.strip()) if out.strip().isdigit() else 0
    # launchd duplicate labels (the outage class)
    dups = []
    _, sysout = sh("sudo -n launchctl list 2>/dev/null | grep jeffreyemanuel | awk '{print $3}'")
    _, guiout = sh("launchctl list 2>/dev/null | grep jeffreyemanuel | awk '{print $3}'")
    sysset = set(filter(None, sysout.split()))
    guiset = set(filter(None, guiout.split()))
    dups = sorted(sysset & guiset)
    planes["launchd-duplicates"] = dups
    # the RTSP watcher is the only thing that re-enables a unit that rebooted
    # without rtspd; dead means a vendor reset silently costs ingest again
    planes["rtsp-watch"] = bool(sh("pgrep -f '[w]yze_rtsp_one_shot.py'")[1].strip())
    # the flash chain pins image md5s for every family (c460 + c660); if any file drifts,
    # the chain dies on the camera *after* a shell was won. Single source of truth is the chain script itself.
    planes["images:tapo"] = check_tapo_images()
    for label in WATCHERS:
        key = "watch:" + label.rsplit(".", 1)[-1]
        planes[key] = "state = running" in sh(f"sudo -n launchctl print system/{label} 2>/dev/null")[1]
    # plist doctor as a cached gate check: runs at most once/15min, written atomically, fail-closed on stale refresh failure
    p_val, p_detail = read_plist_doctor_plane()
    planes["plist-doctor"] = p_val
    if p_detail:
        PLANE_DETAILS["plist-doctor"] = p_detail
    return planes


def latest_proofs(registry_cameras):
    """registry-id -> {vector: (pass, ts)} — keys proofs by registry id.

    Supports both RootProof JSON artifacts (`camera` + `vector`) and native
    pure-Rust `fss.footage_acceptance.v1` receipts (`fss-footage` / `fss-post-flash`).
    """
    # ip -> id map for artifacts recorded by ip
    reg_ids = {c["id"] for c in registry_cameras}
    ip_to_id = {c.get("last_seen_ip"): c["id"] for c in registry_cameras if c.get("last_seen_ip")}
    id_forms = {}
    for c in registry_cameras:
        oct_part = c["id"].split("-")[-1]
        if oct_part.isdigit():
            id_forms[f"192.168.4.{oct_part}"] = c["id"]
    out = {}
    for f in glob.glob(os.path.join(PROOFS, "*.json")):
        try:
            with open(f, encoding="utf-8") as fh:
                d = json.load(fh)
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(d, dict):
            continue
        if d.get("schema") == "fss.footage_acceptance.v1":
            cam_id = d.get("camera_id")
            if cam_id not in reg_ids:
                continue
            ls = d.get("local_scope") if isinstance(d.get("local_scope"), dict) else {}
            preds = d.get("predicates") if isinstance(d.get("predicates"), dict) else {}
            admin_p = preds.get("admin_receipt") if isinstance(preds.get("admin_receipt"), dict) else {}
            ts = str(d.get("recorded_at_utc", ""))
            cur = out.setdefault(cam_id, {})
            old = cur.get("fss-footage")
            if old is None or ts > str(old[1]):
                cur["fss-footage"] = (bool(ls.get("local_media_accepted")), ts)
            post_flash_evaluated = (
                bool(ls.get("require_full"))
                or bool(ls.get("full_post_flash_accepted"))
                or admin_p.get("status") not in (None, "not_verified")
            )
            if post_flash_evaluated:
                old_full = cur.get("fss-post-flash")
                if old_full is None or ts > str(old_full[1]):
                    cur["fss-post-flash"] = (bool(ls.get("full_post_flash_accepted")), ts)
            continue
        cam, vec = d.get("camera"), d.get("vector")
        if not isinstance(cam, str) or not isinstance(vec, str) or not cam or not vec:
            continue
        rid = cam if cam in reg_ids else ip_to_id.get(cam) or id_forms.get(cam)
        if rid is None:
            continue
        cur = out.setdefault(rid, {})
        old = cur.get(vec)
        if old is None or str(d.get("timestamp_utc", "")) > str(old[1]):
            cur[vec] = (bool(d.get("pass")), d.get("timestamp_utc", ""))
    return out


def open_waits():
    out = {}
    try:
        with open(WAITS, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                out[(r.get("cam"), r.get("expectation"))] = r  # last wins
    except OSError:
        pass
    return out


def camera_state(cam, table, proofs, waits):
    mac = norm_mac(cam["mac"])
    ip = table.get(mac)
    present = bool(ip) or (ip is None and cam.get("last_seen_ip") and ping_probe(cam["last_seen_ip"]))
    vector = cam.get("vector", "none")
    cam_proofs = proofs.get(cam["id"], {})
    # rtsp-enable is served by the VENDOR rtspd — passing it does not mean root,
    # so only a shell/installer beacon may upgrade the state to ROOTED.
    ROOT_VECTORS = ("telnet9999", "dropbear22", "beacon-uid0")
    rooted = any(ok and vec in ROOT_VECTORS for vec, (ok, _) in cam_proofs.items())
    # derive state from evidence, not aspiration
    footage_ok = bool(cam_proofs.get("fss-footage", (False, ""))[0])
    if vector == "fss" or (vector == "native-unifi" and footage_ok):
        state = "INGESTING"
    elif rooted:
        state = "ROOTED"
    elif vector == "mitm-ota":
        state = "ARMED"
    elif present:
        state = "PRESENT"
    else:
        state = "OFFLINE"
    # open wait referencing this camera
    open_wait = None
    for (wcam, wexp), r in waits.items():
        if isinstance(wcam, str) and cam["id"] in wcam and r.get("event") == "open":
            open_wait = wexp
            break
    return {
        "id": cam["id"], "mac": cam["mac"], "ip": ip or cam.get("last_seen_ip"),
        "present": bool(present), "vector": vector, "state": state,
        "proofs": cam_proofs,
        "open_wait": open_wait,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--gate", action="store_true", help="exit 2 if any fleet plane is DOWN")
    a = ap.parse_args()

    reg = load()
    table = arp_table()
    proofs = latest_proofs(reg["cameras"])
    waits = open_waits()
    planes = fleet_planes()

    cams = [camera_state(c, table, proofs, waits) for c in reg["cameras"]]

    if a.json:
        print(json.dumps({"generated": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                          "planes": planes, "cameras": cams}, indent=1))
    else:
        print("=== fleet planes ===")
        for name, val in planes.items():
            mark = "✅" if plane_is_healthy(name, val) else "❌"
            detail = PLANE_DETAILS.get(name, "")
            print(f"  {mark} {name}: {val}{'  (' + detail + ')' if detail else ''}")
        print("=== cameras ===")
        print("| camera | state | ip | vector | proofs | open wait |")
        print("|---|---|---|---|---|---|")
        for c in cams:
            p = " ".join(f"{v}{'✅' if ok else '❌'}" for v, (ok, _) in sorted(c["proofs"].items())) or "—"
            print(f"| {c['id']} | {c['state']} | {c['ip'] or '—'} | {c['vector']} | {p} | {c['open_wait'] or '—'} |")

    if a.gate:
        bad = [n for n, v in planes.items() if not plane_is_healthy(n, v)]
        if bad:
            print(f"GATE FAILED: {', '.join(bad)}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
