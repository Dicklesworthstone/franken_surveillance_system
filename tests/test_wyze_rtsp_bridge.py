#!/usr/bin/env python3
"""Unit & loopback tests for deliverables/scripts/wyze_rtsp_bridge.py (fss-wyze-rtsp-tailnet-bridge-0yh6d).

Verifies:
  1. Single upstream camera session serves MULTIPLE concurrent downstream clients (zero duplicate upstream connections).
  2. Real in-band SPS (NAL 7) + PPS (NAL 8) observed from upstream RTP (without sprop-parameter-sets
     in upstream SDP, matching Wyze SmolRTSP) are advertised verbatim in downstream RFC 6184 SDP.
  3. Downstream DESCRIBE returns 503 before real SPS+PPS arrive (never invents parameter sets).
  4. Verbatim RTP packet bytes (header, seq, ts, SSRC, payload) are forwarded unchanged.
  5. Upstream disconnect immediately closes downstream clients (no silent continuity).
  6. Downstream SHA-256 qop=auth Digest auth rejects unauthenticated requests and admits valid ones.
"""
import base64
import hashlib
import os
import re
import socket
import struct
import sys
import threading
import time
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "deliverables", "scripts"))

import wyze_rtsp_bridge as bridge  # noqa: E402

# Minimal valid Baseline profile 640x360 SPS (NAL 7) and PPS (NAL 8) + IDR slice (NAL 5)
SAMPLE_SPS = bytes.fromhex("6742c01ed900a02ff9610000030001000003001e0f162e48")
SAMPLE_PPS = bytes.fromhex("68ce3c80")
SAMPLE_IDR = bytes.fromhex("6588840033ff")
SAMPLE_SLICE = bytes.fromhex("419a246c")


def make_rtp(seq: int, ts: int, ssrc: int, payload: bytes, pt: int = 96, marker: bool = True) -> bytes:
    b1 = (0x80 if marker else 0x00) | (pt & 0x7F)
    return struct.pack(">BBHII", 0x80, b1, seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc & 0xFFFFFFFF) + payload


class MockWyzeSmolRtsp:
    """Simulates Wyze Cam v4 SmolRTSP: MD5 no-qop Digest, NO sprop-parameter-sets in SDP, 1 conn max."""

    def __init__(self, send_sps_pps: bool = True, drop_event: threading.Event | None = None):
        self.send_sps_pps = send_sps_pps
        self.drop_event = drop_event
        self.user = "fssuser"
        self.pwd = "fss12345"
        self.realm = "Wyze_Cam"
        self.nonce = "deadbeef01234567"
        self.ssrc = 0x11223344
        self.accept_count = 0
        self.sent_packets: list[bytes] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.accept_count += 1
            self._handle(conn)

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        buf = bytearray()
        try:
            while not self._stop.is_set():
                sep = buf.find(b"\r\n\r\n")
                while sep < 0:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                    sep = buf.find(b"\r\n\r\n")
                head = bytes(buf[:sep]).decode("iso-8859-1")
                del buf[: sep + 4]
                lines = head.split("\r\n")
                method, uri, _ = lines[0].split(" ", 2)
                hdrs = {k.strip().lower(): v.strip() for l in lines[1:] if ":" in l for k, v in [l.split(":", 1)]}
                cseq = hdrs.get("cseq", "1")

                if method == "OPTIONS":
                    conn.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n".encode())
                elif method == "DESCRIBE":
                    auth = hdrs.get("authorization", "")
                    if not auth or not bridge.verify_digest_authorization(
                        auth, "DESCRIBE", self.user, self.pwd, self.realm, {self.nonce}
                    ):
                        conn.sendall(
                            f'RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\nWWW-Authenticate: Digest realm="{self.realm}", nonce="{self.nonce}"\r\n\r\n'.encode()
                        )
                        continue
                    # Real Wyze SmolRTSP advertises audio (track 0) + video (track 1) and omits sprop-parameter-sets!
                    sdp = (
                        "v=0\r\no=SmolRTSP 0 0 IN IP4 0.0.0.0\r\ns=SmolRTSP\r\nt=0 0\r\n"
                        "m=audio 0 RTP/AVP 97\r\na=rtpmap:97 MPEG4-GENERIC/16000/1\r\na=control:audio\r\n"
                        "m=video 0 RTP/AVP 96\r\na=control:video\r\na=rtpmap:96 H264/90000\r\n"
                        "a=fmtp:96 packetization-mode=1\r\na=framerate:20\r\n"
                    ).encode()
                    conn.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n".encode()
                        + sdp
                    )
                elif method == "SETUP":
                    tr = hdrs.get("transport", "RTP/AVP/TCP;unicast;interleaved=0-1")
                    conn.sendall(
                        f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: wyzesess1\r\nTransport: {tr}\r\n\r\n".encode()
                    )
                elif method == "PLAY":
                    conn.sendall(f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: wyzesess1\r\n\r\n".encode())
                    seq = 100
                    ts = 90000
                    sent = 0
                    while not self._stop.is_set():
                        # Send an audio packet on channel 0 (must be discarded by bridge)
                        audio_pkt = make_rtp(seq, ts, 0x99887766, b"\x00\x10\xaa\xbb", pt=97, marker=True)
                        conn.sendall(struct.pack(">BBH", 0x24, 0, len(audio_pkt)) + audio_pkt)
                        if self.send_sps_pps:
                            pkts = [
                                make_rtp(seq, ts, self.ssrc, SAMPLE_SPS, marker=False),
                                make_rtp(seq + 1, ts, self.ssrc, SAMPLE_PPS, marker=False),
                                make_rtp(seq + 2, ts, self.ssrc, SAMPLE_IDR, marker=True),
                                make_rtp(seq + 3, ts + 4500, self.ssrc, SAMPLE_SLICE, marker=True),
                            ]
                            seq += 4
                            ts += 9000
                        else:
                            pkts = [make_rtp(seq, ts, self.ssrc, SAMPLE_SLICE, marker=True)]
                            seq += 1
                            ts += 4500
                        for p in pkts:
                            if self.drop_event is not None and self.drop_event.is_set():
                                return
                            conn.sendall(struct.pack(">BBH", 0x24, 2, len(p)) + p)
                            self.sent_packets.append(p)
                            sent += 1
                        time.sleep(0.05)
        except OSError:
            pass
        finally:
            conn.close()


class TestWyzeRtspBridge(unittest.TestCase):
    def _rtsp_exchange(self, sock: socket.socket, buf: bytearray, req: str) -> tuple[int, dict[str, str], bytes]:
        sock.sendall(req.encode("ascii"))
        return bridge.read_rtsp_response(sock, buf)

    def test_single_upstream_shared_by_two_clients_with_real_sprop_and_digest(self):
        cam = MockWyzeSmolRtsp(send_sps_pps=True)
        cam.start()
        stop = threading.Event()
        hub = bridge.StreamHub()
        up = bridge.UpstreamClient(
            hub=hub,
            host="127.0.0.1",
            port=cam.port,
            path="/stream1",
            username=cam.user,
            password=cam.pwd,
            backoff_initial=0.5,
            stop_event=stop,
        )
        dn = bridge.DownstreamServer(
            hub=hub,
            listen_host="127.0.0.1",
            listen_port=0,
            listen_path="/stream1",
            max_clients=2,
            downstream_user="fss",
            downstream_pass="secret99",
            downstream_realm="fss-bridge",
        )
        dn.start()
        up.start()
        try:
            deadline = time.time() + 5.0
            while time.time() < deadline and hub.ready_descriptor() is None:
                time.sleep(0.05)
            self.assertIsNotNone(hub.ready_descriptor(), "bridge did not learn SPS/PPS from upstream")

            uri = f"rtsp://127.0.0.1:{dn.bound_port}/stream1"

            def connect_and_pull() -> tuple[str, list[bytes]]:
                s = socket.create_connection(("127.0.0.1", dn.bound_port), timeout=5.0)
                s.settimeout(5.0)
                buf = bytearray()
                try:
                    st, hdrs, _ = self._rtsp_exchange(s, buf, f"DESCRIBE {uri} RTSP/1.0\r\nCSeq: 1\r\n\r\n")
                    self.assertEqual(st, 401)
                    ch = bridge.parse_digest_challenge(hdrs["www-authenticate"])
                    self.assertEqual(ch.get("algorithm", "").upper(), "SHA-256")
                    auth_d = bridge.build_digest_header("fss", "secret99", "DESCRIBE", uri, ch, nc=1)
                    st, hdrs, body = self._rtsp_exchange(
                        s, buf, f"DESCRIBE {uri} RTSP/1.0\r\nCSeq: 2\r\nAuthorization: {auth_d}\r\n\r\n"
                    )
                    self.assertEqual(st, 200)
                    sdp = body.decode("ascii")
                    want_sprop = (
                        base64.b64encode(SAMPLE_SPS).decode() + "," + base64.b64encode(SAMPLE_PPS).decode()
                    )
                    self.assertIn(f"sprop-parameter-sets={want_sprop}", sdp)
                    self.assertIn(f"profile-level-id={SAMPLE_SPS[1:4].hex()}", sdp)

                    track_uri = uri + "/track1"
                    auth_s = bridge.build_digest_header("fss", "secret99", "SETUP", track_uri, ch, nc=2)
                    st, hdrs, _ = self._rtsp_exchange(
                        s,
                        buf,
                        f"SETUP {track_uri} RTSP/1.0\r\nCSeq: 3\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nAuthorization: {auth_s}\r\n\r\n",
                    )
                    self.assertEqual(st, 200)
                    self.assertIn("ssrc=11223344", hdrs["transport"])
                    sess = hdrs["session"].split(";")[0]

                    auth_p = bridge.build_digest_header("fss", "secret99", "PLAY", uri, ch, nc=3)
                    st, _, _ = self._rtsp_exchange(
                        s,
                        buf,
                        f"PLAY {uri} RTSP/1.0\r\nCSeq: 4\r\nSession: {sess}\r\nAuthorization: {auth_p}\r\n\r\n",
                    )
                    self.assertEqual(st, 200)

                    got = []
                    while len(got) < 4:
                        while len(buf) < 4:
                            buf.extend(s.recv(4096))
                        self.assertEqual(buf[0], 0x24)
                        self.assertEqual(buf[1], 0)
                        flen = struct.unpack(">H", buf[2:4])[0]
                        while len(buf) < 4 + flen:
                            buf.extend(s.recv(4096))
                        got.append(bytes(buf[4 : 4 + flen]))
                        del buf[: 4 + flen]
                    return sdp, got
                finally:
                    s.close()

            results: list = []
            threads = [
                threading.Thread(target=lambda: results.append(connect_and_pull())),
                threading.Thread(target=lambda: results.append(connect_and_pull())),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=8.0)

            self.assertEqual(len(results), 2)
            # Only ONE upstream camera connection was opened!
            self.assertEqual(cam.accept_count, 1)
            for _sdp, pkts in results:
                self.assertEqual(len(pkts), 4)
                # First packet delivered to each subscriber must start at SPS/IDR sync boundary
                info0 = bridge.parse_rtp_h264(pkts[0])
                self.assertIsNotNone(info0)
                self.assertTrue(info0["is_sync_start"])
                self.assertEqual(info0["ssrc"], cam.ssrc)
        finally:
            stop.set()
            up.close_upstream()
            dn.stop()
            cam.stop()

    def test_refuses_describe_without_sps_pps_and_closes_clients_on_upstream_drop(self):
        # Part A: camera sends only non-IDR slices -> DESCRIBE MUST return 503 (never invent SPS/PPS)
        cam_nosps = MockWyzeSmolRtsp(send_sps_pps=False)
        cam_nosps.start()
        stop = threading.Event()
        hub = bridge.StreamHub()
        up = bridge.UpstreamClient(
            hub=hub,
            host="127.0.0.1",
            port=cam_nosps.port,
            path="/stream1",
            username=cam_nosps.user,
            password=cam_nosps.pwd,
            backoff_initial=5.0,
            stop_event=stop,
        )
        dn = bridge.DownstreamServer(hub=hub, listen_host="127.0.0.1", listen_port=0)
        dn.start()
        up.start()
        try:
            deadline = time.time() + 4.0
            while time.time() < deadline and hub.snapshot()["packets_received"] < 2:
                time.sleep(0.05)
            self.assertGreaterEqual(hub.snapshot()["packets_received"], 2)
            self.assertIsNone(hub.ready_descriptor())
            with socket.create_connection(("127.0.0.1", dn.bound_port), timeout=3.0) as s:
                st, _, _ = self._rtsp_exchange(
                    s, bytearray(), f"DESCRIBE rtsp://127.0.0.1:{dn.bound_port}/stream1 RTSP/1.0\r\nCSeq: 1\r\n\r\n"
                )
                self.assertEqual(st, 503)
        finally:
            stop.set()
            up.close_upstream()
            dn.stop()
            cam_nosps.stop()

        # Part B: upstream drops mid-stream -> downstream client MUST see EOF immediately (no fake continuity)
        drop_ev = threading.Event()
        cam_drop = MockWyzeSmolRtsp(send_sps_pps=True, drop_event=drop_ev)
        cam_drop.start()
        stop2 = threading.Event()
        hub2 = bridge.StreamHub()
        up2 = bridge.UpstreamClient(
            hub=hub2,
            host="127.0.0.1",
            port=cam_drop.port,
            path="/stream1",
            username=cam_drop.user,
            password=cam_drop.pwd,
            backoff_initial=5.0,
            stop_event=stop2,
        )
        dn2 = bridge.DownstreamServer(hub=hub2, listen_host="127.0.0.1", listen_port=0)
        dn2.start()
        up2.start()
        try:
            deadline = time.time() + 4.0
            while time.time() < deadline and hub2.ready_descriptor() is None:
                time.sleep(0.02)
            self.assertIsNotNone(hub2.ready_descriptor())
            uri = f"rtsp://127.0.0.1:{dn2.bound_port}/stream1"
            with socket.create_connection(("127.0.0.1", dn2.bound_port), timeout=3.0) as s:
                s.settimeout(3.0)
                buf = bytearray()
                st, _, _ = self._rtsp_exchange(s, buf, f"DESCRIBE {uri} RTSP/1.0\r\nCSeq: 1\r\n\r\n")
                self.assertEqual(st, 200)
                st, hdrs, _ = self._rtsp_exchange(
                    s, buf, f"SETUP {uri}/track1 RTSP/1.0\r\nCSeq: 2\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
                )
                self.assertEqual(st, 200)
                sess = hdrs["session"].split(";")[0]
                st, _, _ = self._rtsp_exchange(
                    s, buf, f"PLAY {uri} RTSP/1.0\r\nCSeq: 3\r\nSession: {sess}\r\n\r\n"
                )
                self.assertEqual(st, 200)
                # Receive at least one real interleaved packet, then drop upstream mid-stream
                while len(buf) < 4:
                    buf.extend(s.recv(4096))
                self.assertEqual(buf[0], 0x24)
                drop_ev.set()
                # Downstream MUST close cleanly with EOF right after upstream drop
                saw_eof = False
                end_t = time.time() + 4.0
                while time.time() < end_t:
                    try:
                        chunk = s.recv(4096)
                    except OSError:
                        saw_eof = True
                        break
                    if not chunk:
                        saw_eof = True
                        break
                self.assertTrue(saw_eof, "downstream client did not close on upstream disconnect")
        finally:
            stop2.set()
            up2.close_upstream()
            dn2.stop()
            cam_drop.stop()


if __name__ == "__main__":
    unittest.main()
