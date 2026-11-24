#!/usr/bin/env python3
"""Integration and unit tests for deliverables/scripts/footage_acceptance.py (fss-footage-acceptance-7kj8s).

Exercises the REAL compiled pure-Rust FSS binaries (fss-capture-rtsp, fss-import-rtsp,
fss-event, fss) over loopback RTSP with SHA-256 Digest auth and checked-in Baseline H.264
fixtures (crates/fss-packet/tests/fixtures/avc/baseline.264) — zero ffmpeg, zero mocks of FSS.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "deliverables" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import footage_acceptance as fa  # noqa: E402
import root_proof as rp  # noqa: E402

BASELINE_264 = REPO_ROOT / "crates" / "fss-packet" / "tests" / "fixtures" / "avc" / "baseline.264"


def split_annex_b(data: bytes) -> list[bytes]:
    return [p for p in re.split(rb"\x00\x00\x00\x01|\x00\x00\x01", data) if p]


def build_rtp_stream(mode: str, pictures: int, frame_duration: int = 3600, ssrc: int = 7) -> tuple[list[bytes], str]:
    nals = split_annex_b(BASELINE_264.read_bytes())
    sps = next(n for n in nals if (n[0] & 31) == 7)
    pps = next(n for n in nals if (n[0] & 31) == 8)
    sprop = f"{base64.b64encode(sps).decode()},{base64.b64encode(pps).decode()}"

    if mode == "frozen":
        # Repeat the EXACT first IDR frame (SPS + PPS + SEI + IDR) -> identical pixels every frame.
        first_idr_idx = next(i for i, n in enumerate(nals) if (n[0] & 31) == 5)
        unit = nals[: first_idr_idx + 1]
        seq_nals = unit * pictures
    else:
        # First complete 3-frame GOP (SPS, PPS, SEI, IDR, P, P) has moving testsrc2 content.
        # Keep the 3-frame GOP intact and repeat cleanly to produce >= pictures frames with motion.
        pic_seen = 0
        gop_end = 0
        for i, n in enumerate(nals):
            if (n[0] & 31) in (1, 5):
                pic_seen += 1
                if pic_seen == 3:
                    gop_end = i
                    break
        gop = nals[: gop_end + 1]
        reps = (pictures // 3) + 2
        seq_nals = gop * reps

    chunks: list[bytes] = []
    cur = bytearray()
    rtp_seq = 1
    pic_count = 0
    for nal in seq_nals:
        if pic_count >= pictures:
            break
        kind = nal[0] & 31
        if kind not in (1, 5, 6, 7, 8):
            continue
        is_pic = kind in (1, 5)
        pt = 96 | (0x80 if is_pic else 0)
        ts = 9000 + pic_count * frame_duration
        pkt = struct.pack(">BBHII", 0x80, pt, rtp_seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + nal
        cur.extend(struct.pack(">BBH", 0x24, 0, len(pkt)))
        cur.extend(pkt)
        rtp_seq += 1
        if is_pic:
            chunks.append(bytes(cur))
            cur.clear()
            pic_count += 1
    return chunks, sprop


def verify_sha256_digest(
    auth_header: str,
    method: str,
    user: str,
    password: str,
    realm: str,
    nonce: str,
) -> bool:
    if not auth_header.startswith("Digest "):
        return False
    params: dict[str, str] = {}
    for m in re.finditer(r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^\s,]+))', auth_header[7:]):
        params[m.group(1).lower()] = m.group(2) if m.group(2) is not None else m.group(3)
    if params.get("username") != user or params.get("realm") != realm or params.get("nonce") != nonce:
        return False
    if params.get("qop") != "auth":
        return False
    nc = params.get("nc", "")
    cnonce = params.get("cnonce", "")
    uri = params.get("uri", "")
    if not re.fullmatch(r"[0-9a-fA-F]{8}", nc) or not cnonce or not uri:
        return False
    alg = params.get("algorithm", "SHA-256").upper()
    h = hashlib.sha256 if alg in ("SHA-256", "SHA256") else hashlib.md5
    ha1 = h(f"{user}:{realm}:{password}".encode()).hexdigest()
    ha2 = h(f"{method}:{uri}".encode()).hexdigest()
    want = h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode()).hexdigest()
    return params.get("response", "").lower() == want.lower()


class LoopbackRtspServer(threading.Thread):
    def __init__(
        self,
        *,
        mode: str = "moving",
        pictures: int = 12,
        user: str = "acceptuser",
        password: str = "acceptpass99",
        realm: str = "fss-accept-test",
    ) -> None:
        super().__init__(daemon=True)
        self.mode = mode
        self.pictures = pictures
        self.user = user
        self.password = password
        self.realm = realm
        self.nonce = "deadbeefcafebabe0123456789abcdef"
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])
        # Send pictures + 3 so the final requested picture is cleanly flushed without hitting EOF!
        send_pics = 2 if mode == "drop_midstream" else (pictures + 3)
        self.rtp_chunks, self.sprop = build_rtp_stream(mode, send_pics)

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=3.0)

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _read_req(self, conn: socket.socket) -> tuple[str, int, dict[str, str]] | None:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
        lines = head.splitlines()
        method = lines[0].split(" ", 1)[0]
        headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cseq = int(headers.get("cseq", "0"))
        return method, cseq, headers

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(30.0)
        sdp = (
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=accept-fixture\r\nt=0 0\r\n"
            "a=control:*\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
            f"a=fmtp:96 packetization-mode=1;sprop-parameter-sets={self.sprop}\r\n"
            "a=control:trackID=0\r\n"
        ).encode("utf-8")

        while not self.stop_event.is_set():
            req = self._read_req(conn)
            if req is None:
                return
            method, cseq, headers = req
            auth = headers.get("authorization", "")
            authed = (
                self.mode != "reject_auth"
                and verify_sha256_digest(auth, method, self.user, self.password, self.realm, self.nonce)
            )
            if not authed:
                resp = (
                    f"RTSP/1.0 401 Unauthorized\r\nCSeq: {cseq}\r\n"
                    f'WWW-Authenticate: Digest realm="{self.realm}", nonce="{self.nonce}", '
                    f'algorithm=SHA-256, qop="auth"\r\nContent-Length: 0\r\n\r\n'
                ).encode("utf-8")
                conn.sendall(resp)
                continue

            if method == "DESCRIBE":
                resp = (
                    f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\n"
                    f"Content-Length: {len(sdp)}\r\n\r\n"
                ).encode("utf-8") + sdp
                conn.sendall(resp)
            elif method == "SETUP":
                resp = (
                    f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: SESS42;timeout=60\r\n"
                    f"Transport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\nContent-Length: 0\r\n\r\n"
                ).encode("utf-8")
                conn.sendall(resp)
            elif method == "PLAY":
                resp = (
                    f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: SESS42\r\nContent-Length: 0\r\n\r\n"
                ).encode("utf-8")
                conn.sendall(resp)
                if self.mode == "drop_midstream":
                    conn.sendall(b"".join(self.rtp_chunks))
                    conn.shutdown(socket.SHUT_WR)
                    return
                # Stream at realistic 25fps camera cadence (40ms/picture = 3600 ticks @ 90kHz)
                # so fss-capture-rtsp reads clean picture boundaries without aging partial next
                # frames in wire/assembly buffers during disk-contended window fsyncs.
                for chunk in self.rtp_chunks:
                    if self.stop_event.is_set():
                        return
                    conn.sendall(chunk)
                    time.sleep(0.04)
            elif method in ("TEARDOWN", "OPTIONS", "GET_PARAMETER"):
                resp = (
                    f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: SESS42\r\nContent-Length: 0\r\n\r\n"
                ).encode("utf-8")
                conn.sendall(resp)
                if method == "TEARDOWN":
                    return


class LoopbackOnvifServer(threading.Thread):
    def __init__(self, manufacturer: str, model: str, firmware: str) -> None:
        super().__init__(daemon=True)
        self.payload = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><s:Body>'
            "<tds:GetDeviceInformationResponse>"
            f"<tds:Manufacturer>{manufacturer}</tds:Manufacturer>"
            f"<tds:Model>{model}</tds:Model>"
            f"<tds:FirmwareVersion>{firmware}</tds:FirmwareVersion>"
            "</tds:GetDeviceInformationResponse></s:Body></s:Envelope>"
        ).encode("utf-8")
        self.stop_event = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(0.2)
        self.port = int(self.sock.getsockname()[1])

    def stop(self) -> None:
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.join(timeout=3.0)

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                conn.recv(4096)
                resp = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\n"
                    f"Content-Length: {len(self.payload)}\r\nConnection: close\r\n\r\n"
                ).encode("utf-8") + self.payload
                conn.sendall(resp)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


class TestFootageAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        bins, err = fa.resolve_binaries(None)
        if bins is None:
            raise unittest.SkipTest(f"native FSS binaries unavailable: {err}")
        cls.bins = bins

    def _write_cred(self, tmp: Path, user: str = "acceptuser", password: str = "acceptpass99") -> Path:
        p = tmp / "rtsp.cred"
        p.write_text(f"{user}\n{password}\n", encoding="utf-8")
        os.chmod(p, 0o600)
        return p

    def _fast_tmpdir(self) -> tempfile.TemporaryDirectory:
        # Prefer /tmp (tmpfs) when available so heavy concurrent cargo builds on /data
        # do not induce multi-second NVMe fsync stalls during bounded loopback RTSP tests.
        base = "/tmp" if os.path.isdir("/tmp") else None
        return tempfile.TemporaryDirectory(prefix="fss-accept-test-", dir=base)

    def test_live_loopback_moving_scene_passes_local_acceptance(self) -> None:
        srv = LoopbackRtspServer(mode="moving", pictures=12)
        srv.start()
        try:
            with self._fast_tmpdir() as td:
                tmp = Path(td)
                cred = self._write_cred(tmp)
                out_json = tmp / "receipt.json"
                work_dir = tmp / "work"
                rc = fa.main([
                    "--camera-id", "loop-cam-1",
                    "--family", "wyze-hl_cam4",
                    "--peer", f"127.0.0.1:{srv.port}",
                    "--presentation", "/live/",
                    "--control-root", "/live",
                    "--credential-file", str(cred),
                    "--auth-realm", srv.realm,
                    "--pictures", "12",
                    "--frame-duration-ticks", "3600",
                    "--source-duration-max-ticks", "14400",
                    "--ssrc", "7",
                    "--capture-timeout-ms", "45000",
                    "--zone", "all:0,0,160,128",
                    "--pixel-threshold", "12",
                    "--min-region-pixels", "16",
                    "--min-frames", "8",
                    "--visible-event-mode", "live-variation",
                    "--keep-artifacts", str(work_dir),
                    "--out", str(out_json),
                ])
                self.assertEqual(rc, 0, f"expected pass; receipt={out_json.read_text() if out_json.exists() else 'missing'}")
                doc = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(doc["schema"], "fss.footage_acceptance.v1")
                self.assertTrue(doc["native_rust_pipeline"])
                self.assertFalse(doc["ffmpeg_used"])
                self.assertTrue(doc["local_scope"]["local_media_accepted"])
                self.assertFalse(doc["local_scope"]["full_post_flash_accepted"])
                self.assertEqual(doc["predicates"]["admin_receipt"]["status"], "not_verified")
                self.assertEqual(doc["predicates"]["fw_identity"]["status"], "not_verified")
                self.assertEqual(doc["predicates"]["media_auth"]["status"], "passed")
                self.assertEqual(doc["predicates"]["media_auth"]["session"]["authentication"], "digest")
                self.assertEqual(doc["predicates"]["source_receipt"]["status"], "passed")
                self.assertEqual(doc["predicates"]["continuity"]["status"], "passed")
                self.assertTrue(doc["predicates"]["continuity"]["situation_frame"]["frame_id"])
                self.assertEqual(doc["predicates"]["visible_event"]["status"], "passed")
                self.assertGreaterEqual(doc["predicates"]["visible_event"]["checks"]["unique_luma_digests"], 2)
                self.assertTrue(doc["predicates"]["visible_event"]["checks"]["sensor_health_clear"])
                self.assertEqual(doc["tailnet_scope"]["status"], "not_run_local_first")
        finally:
            srv.stop()

    def test_frozen_stale_image_rejected_by_visible_event_predicate(self) -> None:
        srv = LoopbackRtspServer(mode="frozen", pictures=12)
        srv.start()
        try:
            with self._fast_tmpdir() as td:
                tmp = Path(td)
                cred = self._write_cred(tmp)
                out_json = tmp / "frozen.json"
                work_dir = tmp / "work"
                rc = fa.main([
                    "--camera-id", "frozen-cam-1",
                    "--family", "wyze-hl_cam4",
                    "--peer", f"127.0.0.1:{srv.port}",
                    "--presentation", "/live/",
                    "--control-root", "/live",
                    "--credential-file", str(cred),
                    "--auth-realm", srv.realm,
                    "--pictures", "12",
                    "--frame-duration-ticks", "3600",
                    "--source-duration-max-ticks", "14400",
                    "--ssrc", "7",
                    "--capture-timeout-ms", "45000",
                    "--zone", "all:0,0,160,128",
                    "--min-frames", "8",
                    "--visible-event-mode", "live-variation",
                    "--keep-artifacts", str(work_dir),
                    "--out", str(out_json),
                ])
                self.assertEqual(rc, 1)
                doc = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(doc["predicates"]["media_auth"]["status"], "passed")
                self.assertEqual(doc["predicates"]["source_receipt"]["status"], "passed")
                self.assertEqual(doc["predicates"]["continuity"]["status"], "passed")
                # Frozen image MUST fail visible_event even in live-variation mode!
                vis = doc["predicates"]["visible_event"]
                self.assertEqual(vis["status"], "failed")
                self.assertEqual(vis["checks"]["unique_luma_digests"], 1)
                self.assertFalse(vis["checks"]["non_frozen_ok"])
                self.assertFalse(vis["checks"]["motion_candidate_ok"])
                self.assertFalse(doc["local_scope"]["local_media_accepted"])
        finally:
            srv.stop()

    def test_bad_rtsp_credentials_fails_media_auth(self) -> None:
        srv = LoopbackRtspServer(mode="reject_auth", pictures=12)
        srv.start()
        try:
            with self._fast_tmpdir() as td:
                tmp = Path(td)
                cred = self._write_cred(tmp, user="wrong", password="wrong")
                out_json = tmp / "badauth.json"
                work_dir = tmp / "work"
                rc = fa.main([
                    "--camera-id", "badauth-cam",
                    "--family", "wyze-hl_cam4",
                    "--peer", f"127.0.0.1:{srv.port}",
                    "--presentation", "/live/",
                    "--control-root", "/live",
                    "--credential-file", str(cred),
                    "--auth-realm", srv.realm,
                    "--pictures", "12",
                    "--frame-duration-ticks", "3600",
                    "--ssrc", "7",
                    "--capture-timeout-ms", "5000",
                    "--keep-artifacts", str(work_dir),
                    "--out", str(out_json),
                ])
                self.assertEqual(rc, 1)
                doc = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(doc["predicates"]["media_auth"]["status"], "failed")
                self.assertEqual(doc["predicates"]["source_receipt"]["status"], "failed")
                self.assertEqual(doc["predicates"]["continuity"]["status"], "failed")
                self.assertEqual(doc["predicates"]["visible_event"]["status"], "failed")
        finally:
            srv.stop()

    def test_midstream_eof_drop_fails_continuity(self) -> None:
        srv = LoopbackRtspServer(mode="drop_midstream", pictures=12)
        srv.start()
        try:
            with self._fast_tmpdir() as td:
                tmp = Path(td)
                cred = self._write_cred(tmp)
                out_json = tmp / "drop.json"
                work_dir = tmp / "work"
                rc = fa.main([
                    "--camera-id", "drop-cam",
                    "--family", "wyze-hl_cam4",
                    "--peer", f"127.0.0.1:{srv.port}",
                    "--presentation", "/live/",
                    "--control-root", "/live",
                    "--credential-file", str(cred),
                    "--auth-realm", srv.realm,
                    "--pictures", "12",
                    "--frame-duration-ticks", "3600",
                    "--ssrc", "7",
                    "--capture-timeout-ms", "5000",
                    "--keep-artifacts", str(work_dir),
                    "--out", str(out_json),
                ])
                self.assertEqual(rc, 1)
                doc = json.loads(out_json.read_text(encoding="utf-8"))
                cont = doc["predicates"]["continuity"]
                self.assertEqual(cont["status"], "failed")
                self.assertFalse(cont["complete"])
                self.assertTrue(cont["peer_eof"])
        finally:
            srv.stop()

    def test_battery_tapo_c460_c660_require_sensor_encoder_duty_cycle_proof(self) -> None:
        onvif = LoopbackOnvifServer("custom-sstar", "tapo_c460", "fss-sstar-0.1")
        onvif.start()
        try:
            # Even with a valid ONVIF reply, C460/C660 MUST FAIL without sensor/encoder/duty-cycle proof!
            for fam in ("tapo-c460", "tapo-c660"):
                res_missing = fa.evaluate_fw_identity(
                    family=fam,
                    onvif_host="127.0.0.1",
                    onvif_port=onvif.port,
                    fw_identity_json=None,
                    compat_proof_json=None,
                    expect_manufacturer="custom-sstar",
                    expect_model=None,
                    expect_firmware=None,
                    timeout=3.0,
                )
                self.assertEqual(res_missing["status"], "failed")
                self.assertIn("battery_model_no_stock_rtsp", res_missing["reason"])
                self.assertFalse(res_missing["compatibility_row"]["stock_rtsp"])
                self.assertFalse(res_missing["compatibility_row"]["battery_compat_satisfied"])

            with tempfile.TemporaryDirectory() as td:
                partial = Path(td) / "partial.json"
                partial.write_text(json.dumps({
                    "sensor_driver": True,
                    "encoder_pipeline": True,
                    "duty_cycle_budget": False,
                }), encoding="utf-8")
                res_partial = fa.evaluate_fw_identity(
                    family="tapo-c460",
                    onvif_host="127.0.0.1",
                    onvif_port=onvif.port,
                    fw_identity_json=None,
                    compat_proof_json=str(partial),
                    expect_manufacturer="custom-sstar",
                    expect_model=None,
                    expect_firmware=None,
                    timeout=3.0,
                )
                self.assertEqual(res_partial["status"], "failed")

                full = Path(td) / "full.json"
                full.write_text(json.dumps({
                    "sensor_driver": True,
                    "encoder_pipeline": True,
                    "duty_cycle_budget": True,
                }), encoding="utf-8")
                res_full = fa.evaluate_fw_identity(
                    family="tapo-c460",
                    onvif_host="127.0.0.1",
                    onvif_port=onvif.port,
                    fw_identity_json=None,
                    compat_proof_json=str(full),
                    expect_manufacturer="custom-sstar",
                    expect_model="tapo_c460",
                    expect_firmware="fss-sstar-0.1",
                    timeout=3.0,
                )
                self.assertEqual(res_full["status"], "passed")
                self.assertTrue(res_full["compatibility_row"]["battery_compat_satisfied"])
        finally:
            onvif.stop()

    def test_admin_receipt_root_proof_and_pinned_ssh_hostkey(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            good_rp = tmp / "rp_good.json"
            good_rp.write_text(json.dumps({
                "camera": "192.168.4.39",
                "vector": "dropbear22",
                "pass": True,
                "pinned_hostkey_sha256": "SHA256:AAAA1111bbbb2222cccc3333dddd4444eeee5555fff",
                "checks": [{"name": "dropbear22-uid0", "pass": True, "got": "uid=0(root) gid=0(root)"}],
            }), encoding="utf-8")

            ok = fa.evaluate_admin_receipt(
                admin_receipt_json=str(good_rp),
                ssh_host=None,
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey="SHA256:AAAA1111bbbb2222cccc3333dddd4444eeee5555fff",
                timeout=3.0,
            )
            self.assertEqual(ok["status"], "passed")

            bad_pin = fa.evaluate_admin_receipt(
                admin_receipt_json=str(good_rp),
                ssh_host=None,
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey="SHA256:DIFFERENTPIN",
                timeout=3.0,
            )
            self.assertEqual(bad_pin["status"], "failed")
            self.assertEqual(bad_pin["reason"], "ssh_hostkey_pin_mismatch")

            no_pin = fa.evaluate_admin_receipt(
                admin_receipt_json=None,
                ssh_host="127.0.0.1",
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey=None,
                timeout=3.0,
            )
            self.assertEqual(no_pin["status"], "failed")
            self.assertIn("ssh_pinned_hostkey", no_pin["reason"])

    def test_cli_unknown_family_and_missing_source_exit_2(self) -> None:
        rc1 = fa.main(["--camera-id", "x", "--family", "no-such-family", "--peer", "127.0.0.1:554"])
        self.assertEqual(rc1, 2)
        rc2 = fa.main(["--camera-id", "x", "--family", "wyze-hl_cam4"])
        self.assertEqual(rc2, 2)
        # Anti-neutering guard: cannot weaken anti-frozen unique luma digest bound below 2
        rc3 = fa.main([
            "--camera-id", "x", "--family", "wyze-hl_cam4",
            "--peer", "127.0.0.1:554", "--min-unique-luma-digests", "1",
        ])
        self.assertEqual(rc3, 2)

    def test_pinned_ssh_writes_only_exact_matching_hostkey_line(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            keyscan = tmp / "fake_keyscan.sh"
            keygen = tmp / "fake_keygen.sh"
            ssh_bin = tmp / "fake_ssh.sh"
            captured_kh = tmp / "captured_known_hosts.txt"

            keyscan.write_text(
                "#!/bin/sh\n"
                "echo '127.0.0.1 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQUNPINNED'\n"
                "echo '127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPINNEDKEY'\n",
                encoding="utf-8",
            )
            keygen.write_text(
                "#!/bin/sh\n"
                "if grep -q 'ssh-ed25519' \"$2\"; then\n"
                "  echo '256 SHA256:PINNEDED25519FP 127.0.0.1 (ED25519)'\n"
                "else\n"
                "  echo '2048 SHA256:UNPINNEDRSAFP 127.0.0.1 (RSA)'\n"
                "fi\n",
                encoding="utf-8",
            )
            ssh_bin.write_text(
                "#!/bin/sh\n"
                "for arg in \"$@\"; do\n"
                "  case \"$arg\" in\n"
                f"    UserKnownHostsFile=*) cp \"${{arg#UserKnownHostsFile=}}\" \"{captured_kh}\" ;;\n"
                "  esac\n"
                "done\n"
                "echo 'uid=0(root) gid=0(root)'\n",
                encoding="utf-8",
            )
            for s in (keyscan, keygen, ssh_bin):
                os.chmod(s, 0o755)

            res = fa.evaluate_admin_receipt(
                admin_receipt_json=None,
                ssh_host="127.0.0.1",
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey="SHA256:PINNEDED25519FP",
                timeout=3.0,
                ssh_cmd=str(ssh_bin),
                ssh_keyscan_cmd=str(keyscan),
                ssh_keygen_cmd=str(keygen),
            )
            self.assertEqual(res["status"], "passed")
            kh_text = captured_kh.read_text(encoding="utf-8")
            self.assertIn("ssh-ed25519", kh_text)
            self.assertNotIn("ssh-rsa", kh_text)

    def test_root_proof_regenerate_ledger_skips_non_rootproof_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proofs_dir = Path(td)
            (proofs_dir / "wyze-live-proof.json").write_text(
                json.dumps({"schema": "fss.live_hardware_verification_proof.v1", "ok": True}),
                encoding="utf-8",
            )
            (proofs_dir / "192_168_4_39-rtsp-enable-20261109T011815Z.json").write_text(
                json.dumps({
                    "camera": "192.168.4.39",
                    "vector": "rtsp-enable",
                    "timestamp_utc": "20261109T011815Z",
                    "pass": True,
                }),
                encoding="utf-8",
            )
            orig_proofs, orig_ledger = rp.PROOFS, rp.LEDGER
            try:
                rp.PROOFS = str(proofs_dir)
                rp.LEDGER = str(proofs_dir / "LEDGER.md")
                rp.regenerate_ledger()
                ledger_text = (proofs_dir / "LEDGER.md").read_text(encoding="utf-8")
                self.assertIn("192.168.4.39", ledger_text)
                self.assertIn("rtsp-enable", ledger_text)
            finally:
                rp.PROOFS, rp.LEDGER = orig_proofs, orig_ledger

    def test_mutually_exclusive_sources_non_dict_json_timeout_and_root_proof_redaction(self) -> None:
        from unittest import mock

        # 1. Mutually exclusive source flags return exit 2 immediately
        rc = fa.main([
            "--camera-id", "wyze-39",
            "--family", "wyze-hl_cam4",
            "--peer", "127.0.0.1:554",
            "--use-wyze-bridge", "192.168.4.39",
        ])
        self.assertEqual(rc, 2)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            arr_json = p / "arr.json"
            arr_json.write_text("[1, 2, 3]", encoding="utf-8")

            # 2. Non-dict JSON inputs fail cleanly (zero AttributeError)
            ar = fa.evaluate_admin_receipt(
                admin_receipt_json=str(arr_json),
                ssh_host=None,
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey=None,
                timeout=3.0,
            )
            self.assertEqual(ar["status"], "failed")
            self.assertIn("admin_receipt_json_not_object", ar["reason"])

            fw = fa.evaluate_fw_identity(
                family="tapo-c460",
                onvif_host=None,
                onvif_port=80,
                fw_identity_json=str(arr_json),
                compat_proof_json=str(arr_json),
                expect_manufacturer=None,
                expect_model=None,
                expect_firmware=None,
                timeout=3.0,
            )
            self.assertEqual(fw["status"], "failed")
            self.assertIn("fw_identity_json_not_object", fw["reason"])
            self.assertFalse(fw["compatibility_row"]["battery_compat_satisfied"])

            # 3. Unsupported admin vector emits explicit unsupported_admin_vector reason
            beacon_json = p / "beacon.json"
            beacon_json.write_text(
                json.dumps({
                    "vector": "beacon-uid0",
                    "pass": True,
                    "checks": [{"pass": True, "got": "uid=0(root)"}],
                }),
                encoding="utf-8",
            )
            ar2 = fa.evaluate_admin_receipt(
                admin_receipt_json=str(beacon_json),
                ssh_host=None,
                ssh_port=22,
                ssh_user="root",
                ssh_key=None,
                ssh_pinned_hostkey=None,
                timeout=3.0,
            )
            self.assertEqual(ar2["status"], "failed")
            self.assertEqual(ar2["reason"], "unsupported_admin_vector:beacon-uid0")

            # 4. _run_cmd_safe handles TimeoutExpired and OSError without raising
            with mock.patch.object(fa, "_run_cmd", side_effect=subprocess.TimeoutExpired(["x"], 5)):
                r_to = fa._run_cmd_safe(["x"], timeout=5.0)
            self.assertEqual(r_to.returncode, 124)
            self.assertIn("command_timeout_after_5.0s", r_to.stderr)

            with mock.patch.object(fa, "_run_cmd", side_effect=OSError("noexec")):
                r_os = fa._run_cmd_safe(["x"], timeout=5.0)
            self.assertEqual(r_os.returncode, 127)
            self.assertIn("command_exec_error", r_os.stderr)

            # 5. root_proof.py redacts RTSP password in transcripts and omits bogus pass_ key
            with mock.patch.object(rp.shutil, "which", side_effect=lambda name: f"/usr/bin/{name}"):
                with mock.patch.object(
                    rp.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "width=640\nheight=360\nnb_read_frames=60\n", ""),
                ):
                    chk, transcript = rp.rtsp_capture(
                        "192.0.2.10", 5, {"user": "camuser", "pass": "SuperSecret99!", "stream": "stream1", "secs": 2}
                    )
            self.assertTrue(chk["pass"])
            self.assertNotIn("SuperSecret99!", transcript)
            self.assertIn("rtsp://camuser:***@192.0.2.10/stream1", transcript)

            tftp_dir = p / "tftp"
            tftp_dir.mkdir()
            (tftp_dir / "subdir").mkdir()
            (tftp_dir / "proof.txt").write_text("ok", encoding="utf-8")
            orig_tftp = rp.TFTP_DIR
            try:
                rp.TFTP_DIR = str(tftp_dir)
                checks, _ = rp.tftp_exfil("192.0.2.10", 5, {"marker": "proof.txt"})
            finally:
                rp.TFTP_DIR = orig_tftp
            self.assertEqual(len(checks), 2)
            self.assertTrue(all(c["pass"] for c in checks))
            self.assertNotIn("pass_", checks[1])


if __name__ == "__main__":
    unittest.main()
