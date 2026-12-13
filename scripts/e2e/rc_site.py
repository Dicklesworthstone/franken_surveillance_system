"""Local binary checks on newly commissioned roots, isolated from real sites."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def checked(raw):
    require(b"FSS_SECRET_CANARY" not in raw, "secret in output")
    return json.loads(raw)


def cli(bins, *args, success=True):
    result = subprocess.run(
        [bins / "fss", *args, "--json"], capture_output=True, timeout=30
    )
    require(b"FSS_SECRET_CANARY" not in result.stderr, "secret on stderr")
    require(
        (result.returncode == 0) == success,
        f"unexpected {args[0]} exit {result.returncode}",
    )
    return checked(result.stdout)


def fingerprint(site):
    h = hashlib.sha256()
    for child in sorted(site.rglob("*")):
        require(not child.is_symlink(), "symlink in local fixture")
        h.update(str(child.relative_to(site)).encode() + b"\0")
        if child.is_file():
            h.update(hashlib.sha256(child.read_bytes()).digest())
    return h.hexdigest()


def probe_disclosure(bins, root):
    """Observe credential reads and connection attempts outside the probe."""
    site = root / "private-site"
    site.mkdir(mode=0o700)
    manifest = site / "site.json"
    doc = json.loads(Path("fixtures/site/manifest.v1.json").read_bytes())
    source = doc["sources"][0]
    doc["sources"] = [source]
    keys = [site / f"FSS_SECRET_CANARY_{i}" for i in range(2)]
    for key in keys:
        key.write_bytes(b"operator\nFSS_SECRET_CANARY_CONTENT\n")
        key.chmod(0o600)
        os.utime(key, ns=(0, key.stat().st_mtime_ns))
    auth = dict(credential_file=str(keys[0]), realm="FSS_SECRET_CANARY_REALM",
                legacy_md5=False, legacy_no_qop=False)
    args = ("site", "probe", "--manifest", manifest, "--source", source["source_id"],
            "--codec", "avc", "--timeout-ms", "500")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        port = listener.getsockname()[1]
        source.update(peer=f"127.0.0.1:{port}", authority=f"camera.test:{port}",
                      authentication=auth)
        manifest.write_text(json.dumps(doc))
        preview = cli(bins, *args)
        require(preview["schema"] == "fss.site_probe_preview.v1"
                and preview["authentication"]["credential_reference_redacted"] is True
                and "credential_file" not in preview["authentication"],
                "wrong credential audience")
        approved = (*args, "--approve", preview["approval"])
        rejected = 0
        redacted = 0
        for extra, code in [(("--output", "private"), b"ERR-CLI-MALFORMED-VALUE-001"),
                            (("private-view-179",), b"ERR-CLI-TRAILING-ARGUMENT-001")]:
            refused = subprocess.run([bins / "fss", *approved, *extra, "--json"],
                                     capture_output=True, timeout=10)
            require(refused.returncode == 2 and code in refused.stderr and not refused.stdout,
                    "unexpected private output or diagnostic admission")
            require(b"FSS_SECRET_CANARY" not in refused.stderr
                    and b"private-view-179" not in refused.stderr, "diagnostic disclosure")
            rejected += 1
            if len(extra) == 1:
                require(b"trailing argument `[redacted]`" in refused.stderr,
                        "argument redactor not reached")
                redacted += 1
        auth["credential_file"] = str(keys[1])
        manifest.write_text(json.dumps(doc))
        stale = cli(bins, *approved, success=False)
        require(stale["error_id"] == "ERR-SITE-PROBE-APPROVAL-001"
                and not stale["credential_access_attempted"] and not stale["connection_attempted"],
                "credential substitution did not invalidate approval")
        rejected += 1

        # Never admit either a projected document or a mixed manifest as input.
        auth["credential_file"] = str(keys[0])
        mixed = {**source, "authentication": {**auth, "credential_reference_redacted": True}}
        for invalid in (preview, {**doc, "schema": "fss.site_camera_manifest.v0"},
                        {**doc, "sources": [mixed]}):
            manifest.write_text(json.dumps(invalid))
            denial = cli(bins, *approved, success=False)
            require(denial["error_id"] == "ERR-SITE-SCHEMA-001", "wrong schema refusal")
            rejected += 1
        require(rejected == 6 and redacted == 1, "incomplete refusal checks")
        manifest.write_text(json.dumps(doc))
        require(all(key.stat().st_atime_ns == 0 for key in keys), "unexpected credential read")
        try:
            peer, _ = listener.accept()
        except BlockingIOError:
            pass
        else:
            peer.close()
            raise RuntimeError("unexpected probe connection")

        # Calibrate both witnesses with an approved connection. This loopback
        # listener never replies, so no RTSP session or receipt can be created.
        timeout = cli(bins, *approved, success=False)
        require(timeout["connection_attempted"] and timeout["credential_access_attempted"]
                and not timeout["receipt_issued"], "missing positive control")
        peer, _ = listener.accept()
        peer.close()
        require(keys[0].stat().st_atime_ns > 0 and keys[1].stat().st_atime_ns == 0,
                "credential read witness unavailable or wrong file read")
    return dict(public_previews=1, rejected_inputs=rejected, redacted_arguments=redacted, premature_reads=0,
                premature_connections=0, approved_connections=1, selected_credentials_read=1,
                generation=source["generation"], refusal=stale["error_id"])


def snapshot(bins, site):
    before = fingerprint(site)
    previous = None
    for _ in range(3):
        doctor = cli(bins, "doctor", "--root", site)
        status = cli(bins, "status", "--root", site)
        events = cli(bins, "query", "--target", "events", "--root", site)
        require(
            doctor["verdict"] == "healthy" and status["read_only"], "unhealthy root"
        )
        checks = {c["id"]: c for c in doctor["checks"]}
        layout, ledger = checks["deployment.layout"], checks["ledger.epochs"]
        a, b = status["anchor"], events["inputAnchor"]
        require(
            layout["format_version"] == 2
            and layout["site_lineage"]
            == a["site_lineage"]
            == b["deploymentId"]
            == "site:t31",
            "identity drift",
        )
        require(
            ledger["head_commit_sequence"]
            == a["commit_sequence"]
            == b["capsuleSequence"],
            "position drift",
        )
        require(
            ledger["evidence"]["state_root"] == a["state_root"] == b["authorityRoot"],
            "state drift",
        )
        require(previous is None or previous == status, "unstable inspection")
        previous = status
    require(before == fingerprint(site), "inspection wrote to deployment")
    return dict(
        children_sha256=before,
        sequence=a["commit_sequence"],
        state_root=a["state_root"],
    )


def start(bins, site, ticks):
    return subprocess.Popen(
        [
            bins / "fss-daemon",
            "run",
            "--manifest",
            site / "site.json",
            "--once-ticks",
            str(ticks),
            "--tick-ms",
            "30",
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def drain(proc):
    out, err = proc.communicate(timeout=45)
    require(proc.returncode == 0 and b"FSS_SECRET_CANARY" not in err, "daemon failed")
    stop = checked(out)
    require(
        stop["schema"] == "fss.daemon_shutdown.v1"
        and stop["active_tasks"] == stop["leaked_obligations"] == 0,
        "unclean drain",
    )
    return stop


def stop_child(proc):
    if proc.poll() is None:
        proc.kill()
    proc.communicate(timeout=10)


def lifecycle(bins, root):
    site = root / "lifecycle"
    states = []
    # Reserve an unused loopback endpoint. Never contact a real server.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        quick = cli(
            bins,
            "quickstart",
            f"rtsp://127.0.0.1:{sock.getsockname()[1]}/live",
            "--root",
            site,
            "--site",
            "site:t31",
            "--no-model",
        )
        require(quick["deployment_layout_initialized"], "commissioning failed")
        states.append(snapshot(bins, site))
        for interrupt in (False, True, False):
            offline = cli(bins, "site", "status", "--root", site, success=False)
            require(
                offline.get("error_id") == "ERR-DAEMON-OFFLINE-001",
                "missing stopped diagnostic",
            )
            proc = start(bins, site, 80)
            try:
                deadline = time.monotonic() + 12
                while proc.poll() is None and time.monotonic() < deadline:
                    live = subprocess.run(
                        [bins / "fss", "site", "status", "--root", site, "--json"],
                        capture_output=True,
                        timeout=5,
                    )
                    if live.returncode == 0:
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("no live observation")
                status = checked(live.stdout)
                require(
                    status["pid"] == proc.pid
                    and status["site_id"] == "site:t31"
                    and status["daemon_instance_id"] == f"daemon:site:t31:{proc.pid}",
                    "stale daemon identity",
                )
                if interrupt:
                    # Only the child started here on this disposable site.
                    proc.kill()
                    proc.communicate(timeout=10)
                    require(proc.returncode < 0, "missing interruption")
                    continue
                stop = drain(proc)
            finally:
                stop_child(proc)
            state = snapshot(bins, site)
            require(
                state["state_root"] == stop["state_root"]
                and state["sequence"] == stop["head_commit_sequence"],
                "shutdown drift",
            )
            states.append(state)
        cli(bins, "site", "status", "--root", site, success=False)
    return dict(
        snapshots=states,
        inspections=9,
        live=3,
        interrupted=1,
        clean_drains=2,
        active_tasks=0,
        leaked_obligations=0,
    )


AVC = "crates/fss-packet/tests/fixtures/avc/baseline.264"


def pictures(square):
    if not square:
        return re.split(b"\x00\x00\x00?\x01", Path(AVC).read_bytes())[1:7]
    # Independent 32x32 I_PCM control. Same syntax as avc_decode/tests.rs,
    # two by two macroblocks, IDR followed by four reference pictures.
    units = [bytes.fromhex("674d001ef292d00f08846580"), bytes.fromhex("68ce3c80")]
    for i, prefix in enumerate(
        ("6588840a0d00", "4188892834", "4188922834", "41889b2834", "4188a42834")
    ):
        block = bytes([64 + i]) * 256 + bytes([128]) * 128
        units.append(
            bytes.fromhex(prefix) + block + (b"\x0d\x00" + block) * 3 + b"\x80"
        )
    return units


def play(peer, url, units):
    sps, pps = [base64.b64encode(unit).decode() for unit in units[:2]]
    sdp = (
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=fixture\r\nt=0 0\r\na=control:*\r\n"
        "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
        f"a=fmtp:96 packetization-mode=1;sprop-parameter-sets={sps},{pps}\r\n"
        "a=control:trackID=0\r\n"
    )
    for method, headers, body in [
        ("DESCRIBE", f"Content-Type: application/sdp\r\nContent-Base: {url}/\r\n", sdp),
        (
            "SETUP",
            "Session: local;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
            "",
        ),
        ("PLAY", "Session: local\r\n", ""),
    ]:
        data = b""
        while b"\r\n\r\n" not in data:
            part = peer.recv(4096)
            require(part and len(data) + len(part) <= 16384, "invalid RTSP request")
            data += part
        require(data.startswith(method.encode() + b" "), "unexpected RTSP method")
        seq = re.search(rb"(?i)cseq: *([0-9]+)", data)[1].decode()
        peer.sendall(
            (
                f"RTSP/1.0 200 OK\r\nCSeq: {seq}\r\n{headers}"
                f"Content-Length: {len(body)}\r\n\r\n{body}"
            ).encode()
        )


def geometry(bins, site, dimensions, model, sensor="sensor:fixed", square=False):
    units = pictures(square)
    expected = [32, 32] if square else [160, 128]
    declared = list(map(int, dimensions.split("x"))) if dimensions else [32, 32]
    admitted = declared == expected
    model_path = Path("models/yolox-nano/yolox_nano.fmpk").resolve()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(12)
        url = f"rtsp://127.0.0.1:{server.getsockname()[1]}/live"
        quick = cli(
            bins,
            "quickstart",
            url,
            "--root",
            site,
            "--site",
            "site:t32",
            "--camera-id",
            sensor,
            *(["--dimensions", dimensions] if dimensions else []),
            *(["--model", model_path] if model else ["--no-model"]),
        )
        require(
            quick["sensor_id"] == sensor
            and quick["registered_dimensions"] == declared
            and quick["dimension_basis"]
            == ("declared" if dimensions else "unresolved"),
            "binding drift",
        )
        cli(bins, "site", "validate", "--manifest", site / "site.json")
        proc = start(bins, site, 100)
        try:
            peer, _ = server.accept()
            with peer:
                peer.settimeout(5)
                play(peer, url, units)
                server.close()
                packets = 0
                for i, unit in enumerate([units[0]] + units):
                    picture = unit[0] & 31 in (1, 5)
                    first = 3 if square else 4
                    packet = (
                        struct.pack(
                            "!BBHII",
                            128,
                            224 if picture else 96,
                            i,
                            max(0, i - first) * 3600,
                            7,
                        )
                        + unit
                    )
                    try:
                        peer.sendall(b"$\x00" + struct.pack("!H", len(packet)) + packet)
                    except (ConnectionResetError, BrokenPipeError):
                        break
                    packets += 1
                    time.sleep(0.04)
                require(packets >= first + 1, "no picture delivered after PLAY")
                deadline = time.monotonic() + 6
                while True:
                    live = cli(bins, "site", "status", "--root", site)
                    (camera,) = live["cameras"]
                    require(camera["camera_id"] == sensor, "misrouted stream")
                    frames = camera["frames_ingested"]
                    if (
                        frames
                        or camera["reconnect_count"]
                        or time.monotonic() >= deadline
                    ):
                        break
                    time.sleep(0.04)
                require((frames > 0) == admitted, "wrong frame disposition")
                require(admitted or camera["reconnect_count"] > 0, "missing backoff")
                health = cli(bins, "site", "status", "--root", site, "--camera", sensor)
                require(
                    health["camera_id"] == sensor and health["stream_generation"] > 0,
                    "missing stream identity",
                )
                require(
                    admitted or health["transport_state"] != "streaming",
                    "incorrect live claim",
                )
                stale = cli(
                    bins,
                    "site",
                    "status",
                    "--root",
                    site,
                    "--camera",
                    "sensor:stale",
                    success=False,
                )
                require(
                    stale.get("error_id") == "ERR-DAEMON-UNKNOWN-CAMERA-001",
                    "missing selector refusal",
                )
            stop = drain(proc)
        finally:
            stop_child(proc)
    require(stop["coverage_gaps"] > 0, "missing disconnect gap")
    return dict(
        sensor=sensor,
        stream_generation=health["stream_generation"],
        stale_selector_error=stale["error_id"],
        dimensions=dimensions,
        play=True,
        frames=frames,
        admission_expected=admitted,
        packets=packets,
        coverage_gaps=stop["coverage_gaps"],
        active_tasks=0,
        leaked_obligations=0,
        manifest=quick["daemon_manifest_digest"],
        source_sha256=hashlib.sha256(b"".join(units)).hexdigest(),
        model_sha256=hashlib.sha256(model_path.read_bytes()).hexdigest()
        if model
        else None,
    )
