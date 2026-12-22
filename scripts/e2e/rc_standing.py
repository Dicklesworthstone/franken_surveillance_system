"""Sealed RC-T22 lab peer. Only ephemeral loopback sockets and a fresh test root."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import time

from rc_site import (check_gap, checked, cli, commission_snapshot, commissioning_watch,
                     disconnected, drain, play, require, start, stop_child)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def lab(*cmd, data=None):
    return subprocess.run(cmd, input=data, capture_output=True, check=True, timeout=30).stdout


def make_pictures(rgb):
    # FFmpeg is a fixture encoder here. Decode, custody and inference use the daemon.
    require(sha(rgb) == "7645e51351aa12662a99b3f4e4dc7fddab7c4e7de6c507231ee3a400bd1324bd",
            "silhouette drift")
    avc = lab("ffmpeg", "-nostdin", "-v", "error", "-f", "rawvideo", "-pix_fmt",
              "rgb24", "-s", "360x640", "-r", "25", "-i", "pipe:0", "-c:v", "libx264",
              "-profile:v", "baseline", "-preset", "ultrafast", "-crf", "28",
              "-threads", "1", "-pix_fmt", "yuv420p", "-f", "h264", "pipe:1", data=rgb)
    units = re.split(b"\x00\x00\x00?\x01", avc)[1:]
    require([u[0] & 31 for u in units] == [7, 8, 6, 5, 1, 1, 1, 1], "unexpected AVC structure")
    return units, sha(avc)


def send_pictures(peer, url, units):
    play(peer, url, units)
    seq = 0
    for i, unit in enumerate([units[0], *units]):
        picture = (unit[0] & 31) in (1, 5)
        # RFC 6184 FU-A for large pictures. Keep the marker on the last fragment.
        parts = [unit]
        if len(unit) > 12000:
            parts = []
            for p in range(1, len(unit), 12000):
                flags = (128 if p == 1 else 0) | (64 if p + 12000 >= len(unit) else 0)
                parts.append(bytes([(unit[0] & 224) | 28, (unit[0] & 31) | flags])
                             + unit[p:p + 12000])
        for n, part in enumerate(parts):
            last = picture and n + 1 == len(parts)
            packet = struct.pack("!BBHII", 128, 224 if last else 96, seq, max(0, i - 4) * 3600, 7)
            peer.sendall(b"$\x00" + struct.pack("!H", len(packet) + len(part)) + packet + part)
            seq += 1
        time.sleep(0.04)
    return seq


def local_identity(directory):
    key, crt = directory / "test.key", directory / "test.crt"
    lab("openssl", "req", "-new", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
        "-keyout", key, "-out", crt, "-subj", "/CN=127.0.0.1", "-addext",
        "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE")
    public = lab("openssl", "x509", "-in", crt, "-pubkey", "-noout")
    pin = sha(lab("openssl", "pkey", "-pubin", "-outform", "der", data=public))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(crt, key)
    return context, "sha256:" + pin


def receive(tls, signing_key):
    raw = bytearray()
    while len(raw) < 65536:
        part = tls.recv(4096)
        require(part, "early EOF at local receiver")
        raw.extend(part)
        header, split, body = raw.partition(b"\r\n\r\n")
        if not split:
            continue
        lines = bytes(header).split(b"\r\n")
        require(lines[0] == b"POST /check HTTP/1.1", "unexpected local route")
        headers = {}
        for line in lines[1:]:
            name, value = line.split(b":", 1)
            require(name.lower() not in headers, "duplicate header")
            headers[name.lower()] = value.strip()
        if len(body) == int(headers[b"content-length"]):
            break
    else:
        raise RuntimeError("oversized request")
    delivery = headers[b"x-fss-delivery-id"]
    signed = headers[b"x-fss-timestamp"] + b"." + delivery + b"." + body
    signature = b"sha256=" + hmac.digest(signing_key, signed, "sha256").hex().encode()
    require(hmac.compare_digest(headers[b"x-fss-signature-256"], signature),
            "invalid notification signature")
    payload = checked(body)
    require(payload["operation_id"].encode() == delivery
            and payload["idempotency_key"].encode() == headers[b"idempotency-key"],
            "wire identity drift")
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Request-Id: local-test\r\nConnection: close\r\n\r\n"
    tls.sendall(response)
    return payload, "sha256:" + sha(bytes(raw) + response)


def mcp_gap(bins, root, state, standing_obligation=None):
    calls = [
        ("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                            clientInfo=dict(name="commission", version="1"))),
        ("notifications/initialized", {}),
        ("tools/call", dict(name="session_orient", arguments=dict(view="brief", budget_tokens=1024))),
    ]
    frames = [dict(jsonrpc="2.0", method=m, params=v, **({} if i == 1 else {"id": i}))
              for i, (m, v) in enumerate(calls)]
    peer = subprocess.run(
        [bins / "fss-mcp", "--root", root, "--principal", "principal:commission"],
        input="".join(json.dumps(f) + "\n" for f in frames).encode(),
        capture_output=True, timeout=45, check=True,
    )
    require(b"FSS_SECRET_CANARY" not in peer.stderr, "MCP disclosed a secret")
    hello, page = [checked(line) for line in peer.stdout.splitlines()]
    require(hello["id"] == 0 and page["id"] == 2 and not page["result"]["isError"],
            "missing MCP orientation")
    oriented = json.loads(page["result"]["content"][0]["text"])
    check_gap(oriented, state)
    if standing_obligation is not None:
        require(oriented["payload"]["obligations"] == [standing_obligation],
                "MCP lost the pending standing notification")
    anchor = oriented["payload"]["anchor"]
    require(anchor["capsuleSequence"] == state["sequence"]
            and anchor["authorityRoot"] == state["state_root"], "MCP anchor drift")
    state["mcp_sequence"] = anchor["capsuleSequence"]


def run(bins, directory):
    os.umask(0o077)
    root = directory / "site"
    units, avc_digest = make_pictures((directory / "scene.rgb").read_bytes())
    context, pin = local_identity(directory)
    secret, password = directory / "hook", directory / "pass"
    signing_key = os.urandom(24).hex().encode()
    secret.write_bytes(signing_key)
    password.write_text(os.urandom(24).hex())
    sensor = "sensor:fixed"
    model = Path("models/yolox-nano/yolox_nano.fmpk").resolve()
    extra = ("--vault-dir", root / "vault", "--passphrase-file", password,
             "--motion-sampling", "continuous-v1", "--sentinel-frames", "1")
    with socket.socket() as camera, socket.socket() as sink:
        for sock in (camera, sink):
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(20)
        sink.listen(2)
        url = f"rtsp://127.0.0.1:{camera.getsockname()[1]}/live"
        notify = f"https://127.0.0.1:{sink.getsockname()[1]}/check"
        quick = cli(bins, "quickstart", url, "--site", "site:t32", "--camera-id", sensor,
                    "--dimensions", "360x640", "--root", root, "--model", model, "--notify",
                    notify, "--single-camera-alerts", "--pin-spki", pin,
                    "--vault-passphrase-file", password, "--notify-secret-file", secret)
        require(quick["commissioning"]["alert"] == "configured"
                and quick["detector_model"]["sha256"] == "sha256:" + sha(model.read_bytes()),
                "missing rule or detector")
        commission_snapshot(bins, root)
        review = commissioning_watch(bins, root)
        negative = disconnected(bins, root, sensor, extra)
        offline = commission_snapshot(bins, root, negative)
        review(offline)
        mcp_gap(bins, root, offline)
        require(offline["events"] == 0 and not select.select([sink], [], [], 0)[0]
                and not (root / "effects/standing_alerts.fssj").exists(),
                "disconnected source attempted dispatch")
        review = commissioning_watch(bins, root)
        camera.listen(1)
        proc = start(bins, root, 110, extra)
        receipt = None
        try:
            peer, _ = camera.accept()
            with peer:
                peer.settimeout(6)
                packets = send_pictures(peer, url, units)
                camera.close()
                deadline = time.monotonic() + 180
                while proc.poll() is None and time.monotonic() < deadline:
                    if select.select([sink], [], [], 0.1)[0]:
                        require(receipt is None, "duplicate send")
                        connection, _ = sink.accept()
                        with connection:
                            connection.settimeout(6)
                            with context.wrap_socket(connection, server_side=True) as tls:
                                receipt = receive(tls, signing_key)
                        # A synchronous inference tick may temporarily withhold the status socket.
                        break
                require(receipt is not None, "missing authenticated notification")
                while proc.poll() is None and time.monotonic() < deadline:
                    live = subprocess.run([bins / "fss", "site", "status", "--root", root, "--json"],
                                          capture_output=True, timeout=10)
                    if live.returncode == 0:
                        result = checked(live.stdout)
                        (row,) = result["cameras"]
                        if row["frames_ingested"] > 0:
                            break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("missing live frame")
                health = cli(bins, "site", "status", "--root", root, "--camera", sensor)
                require(result["pid"] == proc.pid and row["camera_id"] == health["camera_id"]
                        == sensor and health["stream_generation"] > 0 and packets > 5,
                        "unproved live camera")
            stop = drain(proc)
        finally:
            stop_child(proc)
        final = commission_snapshot(bins, root, stop)
        payload, transcript = receipt
        # Derive the expected identity from the authenticated wire delivery,
        # independently of all status and orientation projections.
        obligation = "ob:standing:" + sha(payload["operation_id"].encode())[:32]
        review(final, standing_obligation=obligation)
        mcp_gap(bins, root, final, obligation)
        compact = cli(bins, "orient", "--view", "brief", "--compact", "--root", root,
                      "--principal", "principal:commission")
        require(compact["payload"]["obligations"] == [obligation], "compact view lost the pending send")
        event = payload["event"]
        witness = stop["first_admitted_single_sensor_model_witness"]
        require(witness["package_digest"] == quick["detector_model"]["sha256"]
                and witness["stream_generation"] == health["stream_generation"]
                and witness["witness_digest"] == payload["event_revision_digest"]
                and event["zone_ids"] == ["zone:entry"] and event["kind"] == "unknown_presence"
                and event["lifecycle"] == "witnessed",
                "missing source, model or event linkage")
        require(event["revision"] == 1 and event["event_id"].startswith("evt:single:")
                and event["corroboration"] == "none_single_sensor"
                and event["policy_basis"] == "operator_standing_single_sensor_rule"
                and "UNCORROBORATED" in event["summary"] and stop["corroborated_events"] == 0,
                "incorrect single-sensor projection")
        standing = cli(bins, "status", "--root", root)["standing_alerts"]
        (op,) = standing["operations"]
        require(op["state"] == "adapter_accepted" and standing["unresolved"] == 1
                and op["operation_digest"] == "sha256:" + sha(payload["operation_id"].encode()),
                "missing local operation or premature verification")
        restart = disconnected(bins, root, sensor, extra)
        resumed = commission_snapshot(bins, root, restart)
        mcp_gap(bins, root, resumed, obligation)
        require(not select.select([sink], [], [], 0)[0]
                and cli(bins, "status", "--root", root)["standing_alerts"] == standing,
                "resend or receipt drift on restart")
        return dict(sensor=sensor, frames=row["frames_ingested"], packets=packets,
                    site_generation=quick["commissioning"]["generation"],
                    witness=witness, motion_sampling="continuous-v1", sentinel_frames=1,
                    stream_generation=health["stream_generation"],
                    model_sha256=sha(model.read_bytes()), avc_sha256=avc_digest,
                    manifest=quick["daemon_manifest_digest"], disconnected=offline,
                    streamed=final, restarted=resumed, transcript=transcript,
                    operation=payload["operation_id"], event_id=event["event_id"],
                    rule=event["rule_id"], event_root=payload["event_root"],
                    revision_digest=payload["event_revision_digest"],
                    accepted_receipt=op["receipt_digest"])


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]), Path(sys.argv[2])), separators=(",", ":")))
