#!/usr/bin/env python3
"""Unit-test the tailnet acceptance harness (deliverables/scripts/tailnet_acceptance.py).

Covers every contract row against mock servers on loopback (no device, no
network), per docs/exploit/TAILSCALE-ENDSTATE.md §2:

  mock RTSP server      -> rtsp-port, rtsp-handshake, rtsp-frame (real ffmpeg
                           decodes an embedded 64x64 H264 I-frame)
  mock ONVIF/HTTP       -> onvif-capabilities (GetCapabilities shape),
                           onvif-device-info (GetDeviceInformation + --expect-model
                           identity gate, negative: wrong model must FAIL),
                           http-control
  fake ssh shim         -> tailscaled-status (node+peers pass; rc!=0 and
                           single-peer outputs FAIL)
  resolution            -> tailnet-bind row behaviour with no tailscale interface

  python3 tests/test_tailnet_acceptance.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "deliverables" / "scripts" / "tailnet_acceptance.py"
spec = importlib.util.spec_from_file_location("tailnet_acceptance", SCRIPT)
ta = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ta)

FAILURES: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("  PASS  " if cond else "  FAIL  ") + what)
    if not cond:
        FAILURES.append(what)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class MockStack:
    """RTSP + HTTP mock on free ports, plus the fake-ssh shim."""

    def __init__(self) -> None:
        self.rtsp_port = free_port()
        self.http_port = free_port()
        self.server = ta.MockServer(self.rtsp_port, self.http_port)
        self.server.start()
        assert self.server.ready.wait(timeout=3)
        # fake ssh shim: parameterized output via env
        self._tmpdir = Path(tempfile.mkdtemp(prefix="fss-tailnet-shim-"))
        self.ssh_shim = self._tmpdir / "fake-ssh.sh"
        self.ssh_shim.write_text(
            "#!/bin/sh\n"
            'if [ -n "$FAKE_SSH_FAIL" ]; then echo "ssh: connection refused" >&2; exit 255; fi\n'
            'if [ -n "$FAKE_SSH_SOLO" ]; then echo "wyze-424\\tactive\\tdirect 1.2.3.4:41641"; exit 0; fi\n'
            'echo "wyze-424       active     direct 1.2.3.4:41641";\n'
            'echo "peer-node      active     relay \\"tailnet\\"";\n'
            "exit 0\n"
        )
        os.chmod(self.ssh_shim, 0o755)
        # fake sftp shim: real filesystem round-trip of the put/get/rm batch
        self.sftp_shim = self._tmpdir / "fake-sftp.sh"
        self.sftp_shim.write_text(
            "#!/bin/sh\n"
            "batch=$(cat)\n"
            'echo "$batch" | while IFS= read -r line; do\n'
            '  case "$line" in\n'
            '    put\\ *) set -- $line; cp "$2" "$3" ;;\n'
            '    get\\ *) set -- $line; cp "$2" "$3" ;;\n'
            '    rm\\ *) set -- $line; rm -f "$2" ;;\n'
            "  esac\n"
            "done\n"
            'if [ -n "$FAKE_SFTP_FAIL" ]; then echo "sftp: subystem failed" >&2; exit 1; fi\n'
            "exit 0\n"
        )
        os.chmod(self.sftp_shim, 0o755)

    def stop(self) -> None:
        self.server.stop_flag = True
        self.server.join(timeout=2.0)
        shutil.rmtree(self._tmpdir, ignore_errors=True)


def main() -> int:
    FAILURES.clear()
    print("== tailnet_acceptance unit tests (mock servers on loopback)")
    stack = MockStack()
    try:
        time.sleep(0.1)

        # --- positive: every row passes against the mocks
        rows, all_pass, _infra = ta.run_contract(
            "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
            timeout=5.0, require_tailnet_bind=False,
            expect_model="wyze_cam4", ssh_user="root",
            ssh_cmd=str(stack.ssh_shim), want_sftp=True,
            sftp_cmd=str(stack.sftp_shim),
        )
        by_row = {r["row"]: r for r in rows}
        check(all_pass, "all rows pass against mocks")
        check(len(rows) == 10, "exactly 10 contract rows, got %d" % len(rows))
        for row in ("rtsp-port", "rtsp-handshake", "rtsp-frame", "onvif-capabilities",
                    "onvif-device-info", "onvif-profile-s", "http-control",
                    "tailscaled-status", "dropbear-sftp", "tailnet-bind"):
            check(row in by_row and by_row[row]["pass"], "row %s PASS" % row)
        check("decoded" in by_row["rtsp-frame"]["detail"],
              "rtsp-frame detail reports a decoded frame")
        check("thingino" in by_row["onvif-device-info"]["detail"],
              "device-info detail carries Manufacturer=thingino")
        check("H264" in by_row["onvif-profile-s"]["detail"],
              "profile-s detail reports H264 encoder binding")
        check("round-trip" in by_row["dropbear-sftp"]["detail"],
              "sftp detail reports put+get round-trip")
        check("peer lines" in by_row["tailscaled-status"]["detail"],
              "tailscaled-status detail reports peers")

        # --- negative: wrong expected model must fail the identity gate
        rows, all_pass, _infra = ta.run_contract(
            "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
            timeout=5.0, require_tailnet_bind=False,
            expect_model="tapo_c660", ssh_user=None,
        )
        di = next(r for r in rows if r["row"] == "onvif-device-info")
        check(not di["pass"] and "tapo_c660" in di["detail"],
              "onvif-device-info FAILS when Model misses --expect-model")
        ts = next(r for r in rows if r["row"] == "tailscaled-status")
        check(not ts["pass"] and "skipped" in ts["detail"],
              "tailscaled-status is an explicit skip without --ssh-user")
        sf = next(r for r in rows if r["row"] == "dropbear-sftp")
        check(not sf["pass"] and "skipped" in sf["detail"],
              "dropbear-sftp is an explicit skip without --ssh-user/--sftp")

        # --- sftp failure mode via the shim
        os.environ["FAKE_SFTP_FAIL"] = "1"
        ok, detail = ta.sftp_row("127.0.0.1", 22, "root", 5.0,
                                 sftp_cmd=str(stack.sftp_shim))
        check(not ok and "rc=1" in detail, "dropbear-sftp FAILS on shim rc!=0")
        del os.environ["FAKE_SFTP_FAIL"]

        # --- tailscaled-status failure modes via the shim
        env_backup = dict(os.environ)
        os.environ["FAKE_SSH_FAIL"] = "1"
        ok, detail = ta.tailscaled_status_row("127.0.0.1", 22, "root", 5.0,
                                              ssh_cmd=str(stack.ssh_shim))
        check(not ok and "rc=255" in detail, "tailscaled-status FAILS on ssh rc!=0")
        del os.environ["FAKE_SSH_FAIL"]
        os.environ["FAKE_SSH_SOLO"] = "1"
        ok, detail = ta.tailscaled_status_row("127.0.0.1", 22, "root", 5.0,
                                              ssh_cmd=str(stack.ssh_shim))
        check(not ok and "no peers" in detail,
              "tailscaled-status FAILS when status lists no peers")
        os.environ.clear()
        os.environ.update(env_backup)

        # --- exit-code contract: verdict() classification, pinned
        check(ta.EXIT_ALL_PASS == 0 and ta.EXIT_PARTIAL == 1 and ta.EXIT_INFRA == 2,
              "exit-code constants pinned: 0=all-pass, 1=partial, 2=infra-fail")
        check(ta.verdict([{"row": "x", "pass": True, "detail": ""}], False) == 0,
              "verdict: all rows pass -> 0")
        check(ta.verdict([{"row": "x", "pass": True, "detail": ""},
                          {"row": "y", "pass": False, "detail": ""}], False) == 1,
              "verdict: any failed row -> 1 (partial)")
        check(ta.verdict([], False) == 2, "verdict: no rows -> 2 (infra)")
        check(ta.verdict([{"row": "x", "pass": False, "detail": ""}], True) == 2,
              "verdict: infra_fail overrides rows -> 2 even with failures")

        # --- exit-code contract end to end against the mocks
        rc_rows, rc_all, rc_infra = ta.run_contract(
            "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
            timeout=5.0, require_tailnet_bind=False,
            expect_model="wyze_cam4", ssh_user="root",
            ssh_cmd=str(stack.ssh_shim), want_sftp=True, sftp_cmd=str(stack.sftp_shim),
        )
        check(ta.verdict(rc_rows, rc_infra) == 0 and not rc_infra,
              "healthy mock run classifies as exit 0 (all-pass)")

        # a real partial: kill the RTSP mock port so a row fails but the harness ran
        stack.server.stop_flag = True
        time.sleep(0.4)
        rc_rows, rc_all, rc_infra = ta.run_contract(
            "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
            timeout=2.0, require_tailnet_bind=False, ssh_user=None,
        )
        check(not rc_infra and ta.verdict(rc_rows, rc_infra) == 1,
              "mock torn down -> rows fail, harness ran -> exit 1 (partial, not infra)")

        # infra: require the tailscale bind on a host with none -> exit 2
        # Stub tailscale_addrs deterministically so this assertion works on hosts
        # that DO have a live tailscale0 interface as well as hosts without one.
        orig_ts_addrs = ta.tailscale_addrs
        try:
            ta.tailscale_addrs = lambda: set()
            rc_rows, rc_all, rc_infra = ta.run_contract(
                "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
                timeout=2.0, require_tailnet_bind=True, ssh_user=None,
            )
            check(rc_infra and ta.verdict(rc_rows, rc_infra) == 2,
                  "no tailscale interface + required bind -> exit 2 (infra)")

            # When a tailscale interface IS present on this host:
            # 1) require_tailnet_bind=True rejects loopback/LAN targets (exit 1 partial, not infra)
            # 2) require_tailnet_bind=False (--no-bind-check) skips the tailnet-bind requirement
            # 3) remote peer IPs in RFC 6598 100.64.0.0/10 satisfy is_tailnet_ip()
            ta.tailscale_addrs = lambda: {"100.91.120.17"}
            rc_rows, _rc_all, rc_infra = ta.run_contract(
                "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
                timeout=2.0, require_tailnet_bind=True, ssh_user=None,
            )
            tb_req = next(r for r in rc_rows if r["row"] == "tailnet-bind")
            check(not rc_infra and not tb_req["pass"] and ta.verdict(rc_rows, rc_infra) == 1,
                  "tailscale interface present + loopback + required bind -> tailnet-bind FAILS (exit 1)")
            rc_rows, _rc_all, rc_infra = ta.run_contract(
                "127.0.0.1", stack.rtsp_port, stack.http_port, stack.http_port,
                timeout=2.0, require_tailnet_bind=False, ssh_user=None,
            )
            tb_skip = next(r for r in rc_rows if r["row"] == "tailnet-bind")
            check(not rc_infra and tb_skip["pass"],
                  "tailscale interface present + loopback + --no-bind-check -> tailnet-bind PASS")
            check(ta.is_tailnet_ip("100.77.5.12", {"100.91.120.17"}),
                  "remote tailnet peer in 100.64.0.0/10 passes is_tailnet_ip")
            check(not ta.is_tailnet_ip("192.168.4.51", {"100.91.120.17"}),
                  "LAN address 192.168.4.51 fails is_tailnet_ip")
        finally:
            ta.tailscale_addrs = orig_ts_addrs

        # --- onvif_profiles_row must POST to a clean URL path (no trailing detail text/spaces)
        seen_paths: list[str] = []
        strict_port = free_port()
        strict_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        strict_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        strict_sock.bind(("127.0.0.1", strict_port))
        strict_sock.listen(4)
        strict_sock.settimeout(3.0)

        def strict_onvif_server() -> None:
            for _ in range(2):
                try:
                    conn, _ = strict_sock.accept()
                except OSError:
                    break
                try:
                    conn.settimeout(2.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    req_line = buf.split(b"\r\n", 1)[0].decode("utf-8", "replace")
                    parts = req_line.split(" ")
                    req_path = parts[1] if len(parts) >= 2 else ""
                    seen_paths.append(req_line)
                    if len(parts) != 3 or "," in req_path:
                        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        continue
                    if req_path == "/onvif/media_service":
                        body = (
                            '<?xml version="1.0" encoding="UTF-8"?>'
                            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                            'xmlns:trt="http://www.onvif.org/ver10/media/wsdl" '
                            'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>'
                            '<trt:GetProfilesResponse><tt:profile token="p0">'
                            '<tt:VideoEncoderConfiguration><tt:H264/></tt:VideoEncoderConfiguration>'
                            '</tt:profile></trt:GetProfilesResponse></s:Body></s:Envelope>'
                        ).encode()
                    else:
                        body = (
                            '<?xml version="1.0" encoding="UTF-8"?>'
                            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                            'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
                            'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>'
                            '<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Media>'
                            f'<tt:XAddr>http://127.0.0.1:{strict_port}/onvif/media_service</tt:XAddr>'
                            '<tt:StreamingCapabilities><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>'
                            '</tt:StreamingCapabilities></tt:Media></tds:Capabilities>'
                            '</tds:GetCapabilitiesResponse></s:Body></s:Envelope>'
                        ).encode()
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                        + body
                    )
                finally:
                    conn.close()

        strict_thread = threading.Thread(target=strict_onvif_server, daemon=True)
        strict_thread.start()
        try:
            ok_prof, _prof_detail = ta.onvif_profiles_row("127.0.0.1", strict_port, 3.0)
            strict_thread.join(timeout=3.0)
        finally:
            strict_sock.close()
        check(
            ok_prof and len(seen_paths) == 2 and seen_paths[1] == "POST /onvif/media_service HTTP/1.1",
            "onvif-profile-s POSTs clean HTTP/1.1 path /onvif/media_service without trailing detail text",
        )

        # --- JSON schema contract (what the flash-day harness consumes)
        with tempfile.TemporaryDirectory(prefix="fss-tailnet-json-") as d_str, \
             tempfile.TemporaryDirectory(prefix="fss-tailnet-path-") as shimdir_str:
            d = Path(d_str)
            shimdir = Path(shimdir_str)
            json_out = d / "summary.json"
            stack2 = MockStack()
            try:
                time.sleep(0.1)
                # PATH shims so the CLI's default `ssh`/`sftp` hit the fake shells
                for name, target in (("ssh", stack2.ssh_shim), ("sftp", stack2.sftp_shim)):
                    link = shimdir / name
                    os.symlink(target, link)
                env = dict(os.environ, PATH=f"{shimdir}{os.pathsep}{os.environ['PATH']}")
                code = subprocess.run(
                    [sys.executable, str(SCRIPT), "--host", "127.0.0.1",
                     "--rtsp-port", str(stack2.rtsp_port),
                     "--onvif-port", str(stack2.http_port),
                     "--http-port", str(stack2.http_port),
                     "--no-bind-check", "--expect-model", "wyze_cam4",
                     "--ssh-user", "root", "--sftp",
                     "--json"],
                    capture_output=True, text=True, timeout=60, env=env,
                )
                json_out.write_text(code.stdout)
                summary = json.loads(json_out.read_text())
                check(code.returncode == 0, "CLI against mocks exits 0")
                check(summary.get("schema") == "fss.tailnet-acceptance.v1",
                      "JSON schema field is fss.tailnet-acceptance.v1")
                check(summary.get("exit_code") == 0 and summary.get("exit") == "all-pass",
                      "JSON exit_code/exit agree with the exit contract")
                check(summary.get("infra_fail") is False, "JSON infra_fail false on healthy run")
                check(isinstance(summary.get("rows"), list)
                      and all(set(r) == {"row", "pass", "detail"} for r in summary["rows"]),
                      "JSON rows carry exactly {row,pass,detail}")
                check({r["row"] for r in summary["rows"]} ==
                      {"rtsp-port", "rtsp-handshake", "rtsp-frame", "onvif-capabilities",
                       "onvif-device-info", "onvif-profile-s", "http-control",
                       "tailscaled-status", "dropbear-sftp", "tailnet-bind"},
                      "JSON rows list all 10 contract rows")
            finally:
                stack2.stop()

        # --- rtsp-frame against a CLOSED port must fail cleanly (no hang)
        closed = free_port()
        t0 = time.monotonic()
        ok, detail = ta.rtsp_frame_row("127.0.0.1", closed, 3.0)
        elapsed = time.monotonic() - t0
        check(not ok and elapsed < 15.0,
              "rtsp-frame fails bounded (%.1fs) on a closed port: %s" % (elapsed, detail[:60]))

        # --- malformed ONVIF answer must fail, not crash
        ok, detail = ta.onvif_device_info_row("127.0.0.1", closed, 2.0)
        check(not ok, "onvif-device-info fails cleanly on a closed port")
    finally:
        stack.stop()

    print("verdict: %s" % ("PASS" if not FAILURES else "FAIL %d" % len(FAILURES)))
    return 0 if not FAILURES else 1


class TestTailnetAcceptance(unittest.TestCase):
    def test_tailnet_acceptance_contract(self) -> None:
        rc = main()
        self.assertEqual(rc, 0, f"tailnet_acceptance checks failed: {FAILURES}")


if __name__ == "__main__":
    sys.exit(main())
