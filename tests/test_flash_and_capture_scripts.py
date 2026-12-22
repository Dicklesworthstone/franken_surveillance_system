#!/usr/bin/env python3
"""Regression tests for deliverables/scripts flash/capture scripts and scripts/check_reference_rust.sh."""
import hashlib
import http.server
import io
import json
import os
import re
import socket
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TAPO_FLASH = REPO_ROOT / "deliverables" / "scripts" / "tapo_flash_chain.sh"
WYZE_READINESS = REPO_ROOT / "deliverables" / "scripts" / "wyze_flash_readiness.sh"
WYZE_PREFLIGHT = REPO_ROOT / "deliverables" / "scripts" / "wyze_flash_preflight.sh"
WYZE_POSTFLASH = REPO_ROOT / "deliverables" / "scripts" / "wyze_postflash_check.sh"
E2E_RTSP = REPO_ROOT / "deliverables" / "scripts" / "e2e_capture_rtsp.sh"
E2E_CAPTURE = REPO_ROOT / "deliverables" / "scripts" / "e2e_capture.sh"
E2E_CONTINUITY = REPO_ROOT / "deliverables" / "scripts" / "e2e_capture_continuity.sh"
PLIST_DOCTOR = REPO_ROOT / "deliverables" / "scripts" / "plist_doctor.sh"
LIBERATION_UP = REPO_ROOT / "deliverables" / "scripts" / "fss-liberation-up.sh"
CHECK_REF = REPO_ROOT / "scripts" / "check_reference_rust.sh"


def _extract_bash_fn(src: str, name: str) -> str:
    """Extract a top-level bash function definition by brace nesting."""
    m = re.search(rf"(?m)^{re.escape(name)}\(\)\s*\{{", src)
    if not m:
        raise AssertionError(f"function {name}() not found")
    start = m.start()
    depth = 0
    for idx in range(m.end() - 1, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    raise AssertionError(f"unterminated function {name}()")


class FakeBindShellServer:
    """Loopback TCP server emulating Tapo's one-shot bind shell on an ephemeral port."""

    def __init__(self, handler):
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self.commands: list[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                data = b""
                while b"\n" not in data:
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    data += chunk
                cmd = data.decode("utf-8", errors="replace").strip()
                self.commands.append(cmd)
                reply = self._handler(cmd)
                if reply:
                    conn.sendall(reply.encode("utf-8"))

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class TestFlashAndCaptureScripts(unittest.TestCase):
    def test_shell_syntax_all_scripts(self):
        for script in (
            TAPO_FLASH,
            WYZE_READINESS,
            WYZE_PREFLIGHT,
            E2E_CONTINUITY,
            PLIST_DOCTOR,
            LIBERATION_UP,
            CHECK_REF,
        ):
            res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")
        for script in (E2E_RTSP, E2E_CAPTURE, WYZE_POSTFLASH):
            res_sh = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res_sh.returncode, 0, f"sh -n failed for {script}: {res_sh.stderr}")

    def test_tapo_flash_chain_fails_closed_on_dump_error(self):
        def handler(cmd: str) -> str:
            if "FSS-SHELL-OK" in cmd:
                return "FSS-SHELL-OK\n0\nLinux tapo\n"
            if "command -v" in cmd:
                return "have mtd_debug\nhave md5sum\nhave tftp\nhave dd\n"
            if "sensor_name" in cmd:
                return "gc4653\n"
            if "tftp -p" in cmd:
                # Simulate failed tftp backup: with &&, DUMPED-0 must never print.
                return "tftp: timeout\n"
            return ""

        srv = FakeBindShellServer(handler)
        try:
            with tempfile.TemporaryDirectory() as td:
                env = os.environ.copy()
                env.update(
                    {
                        "SHELL_PORT": str(srv.port),
                        "LOG": os.path.join(td, "flash.log"),
                        "OUTDIR": os.path.join(td, "out"),
                        "TALK_HOLD": "0.05",
                    }
                )
                res = subprocess.run(
                    ["bash", str(TAPO_FLASH), "127.0.0.1", "c460"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("dump of mtd0 failed", res.stdout)
                # Confirm dump command used && rather than ; before DUMPED-0
                dump_cmds = [c for c in srv.commands if "tftp -p" in c]
                self.assertEqual(len(dump_cmds), 1)
                self.assertIn("&& echo DUMPED-0", dump_cmds[0])
                # Confirm zero write commands were ever issued after failed dump
                self.assertFalse(
                    any("mtd_debug" in c and "write" in c for c in srv.commands),
                    f"write issued despite failed dump: {srv.commands}",
                )
        finally:
            srv.close()

    def test_tapo_flash_chain_write_part_checks_sentinel_readback_and_mtd_size(self):
        src = TAPO_FLASH.read_text(encoding="utf-8")
        # Confirm char-device stat bug is gone and /proc/mtd hex sizing is used
        self.assertNotIn("stat -c %s /dev/mtd", src)
        self.assertIn("/proc/mtd", src)
        md5_stream_fn = _extract_bash_fn(src, "md5_stream")
        write_part_fn = _extract_bash_fn(src, "write_part")

        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "rootfs.bin"
            payload = (b"TAPO-SQUASHFS-TEST-BLOCK" * 400)[:8192]
            assert len(payload) == 8192
            img.write_bytes(payload)
            want_head = hashlib.md5(payload[:4096]).hexdigest()
            wrong_head = hashlib.md5(b"\x00" * 4096).hexdigest()
            log_file = Path(td) / "test.log"

            def run_write_part(caps: str, write_reply: str, readback_reply: str):
                script = f"""
set -u
LOG={str(log_file)!r}
CAPS={caps!r}
log() {{ echo "$*"; }}
{md5_stream_fn}
talk() {{
  shift
  cmd="$*"
  case "$cmd" in
    *"WRITE-OK-"*) printf '%s\\n' {write_reply!r} ;;
    *"bs=4096 count=1"*) printf '%s\\n' {readback_reply!r} ;;
    *) ;;
  esac
}}
{write_part_fn}
write_part 11 rootfs.squashfs.ssc30kq {str(img)!r}
"""
                return subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True, timeout=10
                )

            # 1. Missing WRITE-OK sentinel must fail (return 1)
            r1 = run_write_part("have flash_erase", "erase error", f"{want_head}  -")
            self.assertEqual(r1.returncode, 1, r1.stdout + r1.stderr)
            self.assertIn("missing WRITE-OK-11", r1.stdout)

            # 2. First-block MD5 readback mismatch must fail (return 1)
            r2 = run_write_part("have flash_erase", "WRITE-OK-11", f"{wrong_head}  -")
            self.assertEqual(r2.returncode, 1, r2.stdout + r2.stderr)
            self.assertIn("first-block md5 mismatch", r2.stdout)

            # 3. Empty readback must fail (return 1)
            r3 = run_write_part("have flash_erase", "WRITE-OK-11", "")
            self.assertEqual(r3.returncode, 1, r3.stdout + r3.stderr)

            # 4. Matching WRITE-OK + matching first-block MD5 must succeed (return 0)
            r4 = run_write_part("have flash_erase", "WRITE-OK-11", f"{want_head}  -")
            self.assertEqual(r4.returncode, 0, r4.stdout + r4.stderr)

            # 5. Execute the exact mtd_debug /proc/mtd sizing shell snippet against fake /proc/mtd
            fake_proc_mtd = Path(td) / "proc_mtd"
            fake_proc_mtd.write_text(
                'dev:    size   erasesize  name\nmtd11: 00010000 00001000 "rootfs"\n',
                encoding="utf-8",
            )
            fake_bin = Path(td) / "bin"
            fake_bin.mkdir()
            mtd_log = Path(td) / "mtd_debug.log"
            mtd_stub = fake_bin / "mtd_debug"
            mtd_stub.write_text(
                f'#!/bin/sh\necho "$@" >> {str(mtd_log)!r}\nexit 0\n', encoding="utf-8"
            )
            mtd_stub.chmod(0o755)
            # Stub sync in the isolated PATH so the test does not flush the whole host's dirty page cache.
            sync_stub = fake_bin / "sync"
            sync_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sync_stub.chmod(0o755)
            # Extract the mtd_debug remote command string from tapo_flash_chain.sh
            m_cmd = re.search(
                r'\*"have mtd_debug"\*\)\s*\n\s*out=\$\(talk 30 "(.*)"\)', src
            )
            self.assertIsNotNone(m_cmd, "mtd_debug branch not found")
            remote_tpl = m_cmd.group(1)
            # Simulate host-side double-quoted expansion: unescaped $idx/$f expand first,
            # then \$ -> $ and \" -> " become the literal remote camera shell command.
            remote_tpl = re.sub(r"(?<!\\)\$idx\b", "11", remote_tpl)
            remote_tpl = re.sub(r"(?<!\\)\$f\b", str(img), remote_tpl)
            remote_tpl = (
                remote_tpl.replace(r"\$", "$")
                .replace(r'\"', '"')
                .replace("/proc/mtd", str(fake_proc_mtd))
            )
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}:{env['PATH']}"
            r_mtd = subprocess.run(
                ["sh", "-c", remote_tpl], env=env, capture_output=True, text=True, timeout=10
            )
            self.assertEqual(r_mtd.returncode, 0, r_mtd.stdout + r_mtd.stderr)
            self.assertIn("WRITE-OK-11", r_mtd.stdout)
            calls = mtd_log.read_text(encoding="utf-8").splitlines()
            # 0x00010000 = 65536 bytes erase, 8192 bytes image write
            self.assertEqual(calls[0], "erase /dev/mtd11 0 65536")
            self.assertEqual(calls[1], f"write /dev/mtd11 0 8192 {img}")

            # 6. Oversize image (image > partition size) must refuse without calling mtd_debug
            mtd_log.unlink()
            tiny_proc_mtd = Path(td) / "proc_mtd_tiny"
            tiny_proc_mtd.write_text(
                'dev:    size   erasesize  name\nmtd11: 00001000 00001000 "rootfs"\n',
                encoding="utf-8",
            )
            remote_tiny = remote_tpl.replace(str(fake_proc_mtd), str(tiny_proc_mtd))
            r_tiny = subprocess.run(
                ["sh", "-c", remote_tiny], env=env, capture_output=True, text=True, timeout=10
            )
            self.assertNotEqual(r_tiny.returncode, 0)
            self.assertNotIn("WRITE-OK-11", r_tiny.stdout)
            self.assertFalse(mtd_log.exists(), "mtd_debug must not run when image > partition size")

            # 7. BusyBox-minimal PATH (NO awk, NO stat, padded wc -c output) must still succeed
            #    with exact trimmed byte size and zero external awk/printf/stat dependencies.
            bb_bin = Path(td) / "bb_bin"
            bb_bin.mkdir()
            (bb_bin / "mtd_debug").write_text(mtd_stub.read_text(encoding="utf-8"), encoding="utf-8")
            (bb_bin / "mtd_debug").chmod(0o755)
            (bb_bin / "sync").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bb_bin / "sync").chmod(0o755)
            wc_stub = bb_bin / "wc"
            wc_stub.write_text("#!/bin/sh\necho '    8192'\n", encoding="utf-8")
            wc_stub.chmod(0o755)
            bb_env = {"PATH": str(bb_bin)}
            r_bb = subprocess.run(
                ["/bin/sh", "-c", remote_tpl], env=bb_env, capture_output=True, text=True, timeout=10
            )
            self.assertEqual(r_bb.returncode, 0, r_bb.stdout + r_bb.stderr)
            self.assertIn("WRITE-OK-11", r_bb.stdout)
            bb_calls = mtd_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(bb_calls[0], "erase /dev/mtd11 0 65536")
            self.assertEqual(bb_calls[1], f"write /dev/mtd11 0 8192 {img}")

            # 8. Missing image file must fail closed without arithmetic syntax errors or mtd_debug calls
            mtd_log.unlink()
            remote_missing = remote_tpl.replace(str(img), str(Path(td) / "does_not_exist.bin"))
            r_miss = subprocess.run(
                ["/bin/sh", "-c", remote_missing],
                env=bb_env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(r_miss.returncode, 0)
            self.assertNotIn("WRITE-OK-11", r_miss.stdout)
            self.assertFalse(mtd_log.exists(), "mtd_debug must not run when image file is missing")

    def test_wyze_flash_preflight_norm_mac_preserves_hex_and_cleans_tmp(self):
        src = WYZE_PREFLIGHT.read_text(encoding="utf-8")
        code_lines = "\n".join(
            ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn('trap \'rm -rf "$TMPCAP"\' EXIT', code_lines)
        self.assertNotIn("$i + 0", code_lines)
        self.assertNotIn("o[i] + 0", code_lines)
        norm_fn = _extract_bash_fn(src, "norm_mac")
        arp_fn = _extract_bash_fn(src, "arp_lookup_ip")

        script = f"""
set -eu
{norm_fn}
echo "A=$(norm_mac '80:48:2c:4b:cf:0b')"
echo "B=$(norm_mac '80:48:2C:4B:CF:b')"
echo "C=$(norm_mac '80:48:2a:4f:aa:ff')"
"""
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
        self.assertEqual(lines["A"], "80:48:2c:4b:cf:0b")
        self.assertEqual(lines["B"], "80:48:2c:4b:cf:0b")
        self.assertEqual(lines["C"], "80:48:2a:4f:aa:ff")
        self.assertNotEqual(lines["A"], lines["C"])

        # Verify arp_lookup_ip does NOT collide 80:48:2a:4f:aa:ff with 80:48:2c:4b:cf:0b
        arp_script = f"""
set -eu
{norm_fn}
sudo() {{
  printf '? (192.168.4.99) at 80:48:2a:4f:aa:ff on en0 ifscope [ethernet]\\n'
  printf '? (192.168.4.51) at 80:48:2c:4b:cf:b on en0 ifscope [ethernet]\\n'
}}
{arp_fn}
arp_lookup_ip '80:48:2c:4b:cf:0b'
"""
        r_arp = subprocess.run(
            ["bash", "-c", arp_script], capture_output=True, text=True, timeout=10
        )
        self.assertEqual(r_arp.returncode, 0, r_arp.stderr)
        self.assertEqual(r_arp.stdout.strip(), "192.168.4.51")

    def test_wyze_flash_readiness_a9_and_a7_never_false_pass(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fwserve = td_path / "fwserve"
            fwserve.mkdir()

            def make_tar(name: str, members: list[tuple[str, bytes, int]]) -> tuple[Path, str]:
                p = fwserve / name
                with tarfile.open(p, "w") as tf:
                    for mname, data, mode in members:
                        ti = tarfile.TarInfo(name=mname)
                        ti.size = len(data)
                        ti.mode = mode
                        tf.addfile(ti, io.BytesIO(data))
                return p, hashlib.md5(p.read_bytes()).hexdigest()

            def run_readiness(cap_name: str, md5_val: str, forge_url: str = "http://127.0.0.1:1") -> str:
                pb = td_path / "fake_plistbuddy.sh"
                pb.write_text(
                    f"""#!/bin/sh
case "$2" in
  *REWRITE*) echo 1 ;;
  *OTA_MD5*) printf '%s\\n' {md5_val!r} ;;
  *CAP_PATH*) printf '%s\\n' {cap_name!r} ;;
  *OTA_URL*) echo "" ;;
esac
""",
                    encoding="utf-8",
                )
                pb.chmod(0o755)
                env = os.environ.copy()
                env.update(
                    {
                        "FW_SERVE_DIR": str(fwserve),
                        "PLIST_BUDDY": str(pb),
                        "FORGE_URL": forge_url,
                        "IMG_PLANE_URL": "http://127.0.0.1:1/img.bin",
                    }
                )
                res = subprocess.run(
                    ["bash", str(WYZE_READINESS)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                return res.stdout

            # Case 1: tar WITHOUT Upgrade/upgraderun.sh must FAIL A9 (never false-pass!)
            _, md5_missing = make_tar("missing.tar", [("Upgrade/other.txt", b"hi\n", 0o644)])
            out1 = run_readiness("missing.tar", md5_missing)
            self.assertIn("✗ A9 capsule missing Upgrade/upgraderun.sh", out1)
            self.assertNotIn("✓ A9", out1)
            self.assertIn("✓ A3 OTA_MD5 matches capsule", out1)
            # Dead forge URL must report no-response, NOT empty-string MD5 d41d8cd98f00b204e9800998ecf8427e
            self.assertIn("✗ A7 forge capsule md5 mismatch (no-response)", out1)
            self.assertNotIn("d41d8cd98f00b204e9800998ecf8427e", out1)

            # Case 2: corrupt tarball must FAIL A9
            corrupt = fwserve / "corrupt.tar"
            corrupt.write_bytes(b"NOT A VALID TAR ARCHIVE")
            out2 = run_readiness("corrupt.tar", hashlib.md5(corrupt.read_bytes()).hexdigest())
            self.assertIn("✗ A9 capsule missing Upgrade/upgraderun.sh", out2)
            self.assertNotIn("✓ A9", out2)

            # Case 3: empty OTA_MD5 must FAIL A7 (never false-pass "" = "")
            out3 = run_readiness("missing.tar", "")
            self.assertIn("✗ A7 cannot verify", out3)
            self.assertNotIn("✓ A7", out3)

            # Case 4: valid rendered installer + executable busybox must PASS A3, A9, A11 with exact size (9B)
            good_tar, md5_good = make_tar(
                "good.tar",
                [
                    ("Upgrade/upgraderun.sh", b"#!/bin/sh\nHOST=192.168.4.160\nexit 0\n", 0o755),
                    ("Upgrade/busybox", b"\x7fELFdummy", 0o755),
                ],
            )
            good_bytes = good_tar.read_bytes()

            class ForgeHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.path == "/good.tar":
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(good_bytes)))
                        self.end_headers()
                        self.wfile.write(good_bytes)
                    else:
                        body = b"404 not found"
                        self.send_response(404)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)

                def log_message(self, format, *args):
                    pass

            httpd = http.server.HTTPServer(("127.0.0.1", 0), ForgeHandler)
            srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            srv_thread.start()
            try:
                forge_base = f"http://127.0.0.1:{httpd.server_port}"
                out4 = run_readiness("good.tar", md5_good, forge_url=forge_base)
                self.assertIn("✓ A3 OTA_MD5 matches capsule", out4)
                self.assertIn("✓ A7 forge serves capsule byte-verified", out4)
                self.assertIn("✓ A9 capsule installer fully rendered", out4)
                self.assertIn("✓ A11 capsule carries executable busybox (9B)", out4)

                # Case 5: unrendered @HOST@ placeholder must FAIL A9, and 404 on forge must FAIL A7 with no-response
                _, md5_unrend = make_tar(
                    "unrend.tar",
                    [("Upgrade/upgraderun.sh", b"#!/bin/sh\nHOST=@HOST@\n", 0o755)],
                )
                out5 = run_readiness("unrend.tar", md5_unrend, forge_url=forge_base)
                self.assertIn("✗ A9 capsule has unrendered placeholders", out5)
                self.assertNotIn("✓ A9", out5)
                self.assertIn("✗ A7 forge capsule md5 mismatch (no-response)", out5)
            finally:
                httpd.shutdown()
                httpd.server_close()

    def test_e2e_capture_rtsp_posix_sh_no_random_and_watch_fail_closed(self):
        src = E2E_RTSP.read_text(encoding="utf-8")
        code_lines = "\n".join(
            ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertNotIn("$RANDOM", code_lines)
        self.assertIn('trap \'rm -f "$CRED"\' EXIT', code_lines)
        self.assertIn('rm -f "$ROOT/capture.jsonl"', code_lines)
        self.assertIn("WATCH_FAILS", code_lines)
        self.assertIn('> "$ROOT/orient.json"', code_lines)

        cap_src = E2E_CAPTURE.read_text(encoding="utf-8")
        self.assertIn('trap \'rm -f "$CFG"\' EXIT', cap_src)
        self.assertIn("umask 077", cap_src)
        self.assertIn('rm -f "$CFG"', cap_src)
        self.assertIn("returned no bind_ip", cap_src)
        self.assertNotIn("watch.log 2>&1 || true", cap_src)
        self.assertIn("> /tmp/e2e-orient.json", cap_src)

        cont_src = E2E_CONTINUITY.read_text(encoding="utf-8")
        self.assertIn('bad "indexing_tests failed"', cont_src)
        self.assertIn("except ValueError:", cont_src)

        digest_fn = _extract_bash_fn(src, "digest")
        new_archive_fn = _extract_bash_fn(src, "new_archive")
        script = f"""
set -eu
ROOT=/tmp/test-e2e-rtsp
ARCHIVE=""
PINS=""
ATTEMPT_N=0
{digest_fn}
{new_archive_fn}
H=$(digest hello)
new_archive
A1="$ARCHIVE"
new_archive
A2="$ARCHIVE"
printf 'H=%s\\nA1=%s\\nA2=%s\\n' "$H" "$A1" "$A2"
"""
        res = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        vals = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
        self.assertEqual(vals["H"], hashlib.sha256(b"hello").hexdigest())
        self.assertNotEqual(vals["A1"], vals["A2"])

    def test_plist_doctor_flags_arg0_p4_and_json_escaping(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Minimal plistlib-backed PlistBuddy shim for cross-platform testing
            pb = td_path / "plistbuddy.py"
            pb.write_text(
                """#!/usr/bin/env python3
import plistlib, sys
assert sys.argv[1] == "-c"
cmd, path = sys.argv[2], sys.argv[3]
assert cmd.startswith("Print :")
parts = [p for p in cmd[len("Print :"):].split(":") if p != ""]
with open(path, "rb") as f:
    cur = plistlib.load(f)
for part in parts:
    if isinstance(cur, list):
        idx = int(part)
        if idx < 0 or idx >= len(cur):
            sys.exit(1)
        cur = cur[idx]
    elif isinstance(cur, dict):
        if part not in cur:
            sys.exit(1)
        cur = cur[part]
    else:
        sys.exit(1)
if isinstance(cur, dict):
    for k, v in cur.items():
        print(f"{k} = {v}")
else:
    print(cur)
""",
                encoding="utf-8",
            )
            pb.chmod(0o755)

            daemons = td_path / "LaunchDaemons"
            agents = td_path / "LaunchAgents"
            daemons.mkdir()
            agents.mkdir()

            # Plist 1: ProgramArguments[0] is a worktree script path (previously skipped by off-by-one!)
            (daemons / "com.test.arg0.plist").write_text(
                """<?xml version="1.0"?><plist version="1.0"><dict>
  <key>Label</key><string>com.test.arg0</string>
  <key>ProgramArguments</key><array>
    <string>/Users/x/proj/.ntm/worktrees/w1/deliverables/scripts/run.sh</string>
  </array>
</dict></plist>
""",
                encoding="utf-8",
            )
            # Plist 2: LaunchAgent with existing read-only log file inside writable log dir (P4)
            logdir = td_path / "logs"
            logdir.mkdir()
            ro_log = logdir / "agent.out.log"
            ro_log.write_text("root-owned-sim\n", encoding="utf-8")
            ro_log.chmod(0o444)
            (agents / "com.test.p4.plist").write_text(
                f"""<?xml version="1.0"?><plist version="1.0"><dict>
  <key>Label</key><string>com.test.p4</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string><string>exit 0</string>
  </array>
  <key>StandardOutPath</key><string>{ro_log}</string>
</dict></plist>
""",
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PLIST_BUDDY"] = str(pb)
            env["PLIST_DOCTOR_ROOTS"] = f"{daemons} {agents}"

            # 1. Both flag orders (--json --only LABEL and --only LABEL --json) must output valid JSON
            for args in (
                ["--json", "--only", "com.test.arg0"],
                ["--only", "com.test.arg0", "--json"],
            ):
                r = subprocess.run(
                    ["bash", str(PLIST_DOCTOR), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                parsed = json.loads(r.stdout)
                self.assertEqual(parsed["checked"], 1)
                checks = {it["check"] for it in parsed["items"]}
                self.assertIn("P1-worktree-path", checks)

            # 2. Existing unwritable log file in writable dir must trigger P4-logdir-unwritable (non-root)
            if os.geteuid() != 0:
                r_p4 = subprocess.run(
                    ["bash", str(PLIST_DOCTOR), "--only", "com.test.p4", "--json"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                parsed_p4 = json.loads(r_p4.stdout)
                checks_p4 = {it["check"] for it in parsed_p4["items"]}
                self.assertIn("P4-logdir-unwritable", checks_p4)

    def test_fss_liberation_up_honors_force_on_dirty_gate(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            launchd = td_path / "launchd"
            launchd.mkdir()
            # Create stub plists for every lane listed in fss-liberation-up.sh
            src = LIBERATION_UP.read_text(encoding="utf-8")
            for label in re.findall(r"com\.jeffreyemanuel\.[a-z0-9-]+", src):
                (launchd / f"{label}.plist").write_text("<plist/>", encoding="utf-8")
            fake_bin = td_path / "bin"
            fake_bin.mkdir()
            sudo_stub = fake_bin / "sudo"
            sudo_stub.write_text('#!/bin/sh\necho "state = running"\nexit 0\n', encoding="utf-8")
            sudo_stub.chmod(0o755)
            status_stub = td_path / "status.py"
            status_stub.write_text("import sys\nprint('cam DOWN')\nsys.exit(1)\n", encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{fake_bin}:{env['PATH']}",
                    "LAUNCHD": str(launchd),
                    "STATUS": str(status_stub),
                    "PYTHON": "python3",
                }
            )
            r_default = subprocess.run(
                ["bash", str(LIBERATION_UP)], env=env, capture_output=True, text=True, timeout=45
            )
            self.assertEqual(r_default.returncode, 1, r_default.stdout + r_default.stderr)
            r_force = subprocess.run(
                ["bash", str(LIBERATION_UP), "--force"],
                env=env,
                capture_output=True,
                text=True,
                timeout=45,
            )
            self.assertEqual(r_force.returncode, 0, r_force.stdout + r_force.stderr)

    def test_fleet_status_checks_both_tapo_families_and_gate_fails_closed(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "fleet_status", REPO_ROOT / "deliverables" / "scripts" / "fleet_status.py"
        )
        fs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fs)

        # --gate predicate must reject non-boolean/error string states (e.g. missing plist-doctor cache)
        self.assertFalse(fs.plane_is_healthy("plist-doctor", "no cache (doctor not yet run)"))
        self.assertFalse(fs.plane_is_healthy("broker:8883", False))
        self.assertTrue(fs.plane_is_healthy("broker:8883", True))
        self.assertFalse(fs.plane_is_healthy("pf-rdr", 0))
        self.assertTrue(fs.plane_is_healthy("pf-rdr", 2))
        self.assertTrue(fs.plane_is_healthy("launchd-duplicates", []))
        self.assertFalse(fs.plane_is_healthy("launchd-duplicates", ["com.test.dup"]))

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            fw_dir = td_path / "fw"
            fw_dir.mkdir()
            c460_r = b"c460-rootfs"
            c460_k = b"c460-kernel"
            c660_r = b"c660-rootfs"
            c660_k = b"c660-kernel"
            chain = td_path / "tapo_flash_chain.sh"
            chain.write_text(
                f"""
  c460)
    IMG_ROOTFS=rootfs.c460; MD5_ROOTFS={hashlib.md5(c460_r).hexdigest()}
    IMG_KERNEL=kernel.c460; MD5_KERNEL={hashlib.md5(c460_k).hexdigest()}
    ;;
  c660)
    IMG_ROOTFS=rootfs.c660; MD5_ROOTFS={hashlib.md5(c660_r).hexdigest()}
    IMG_KERNEL=kernel.c660; MD5_KERNEL={hashlib.md5(c660_k).hexdigest()}
    ;;
""",
                encoding="utf-8",
            )
            # Only c660 present -> MUST fail because c460 is missing (old code overwrote c460 pins!)
            (fw_dir / "rootfs.c660").write_bytes(c660_r)
            (fw_dir / "kernel.c660").write_bytes(c660_k)
            self.assertFalse(fs.check_tapo_images(str(chain), fw_dirs=(str(fw_dir),)))

            # Both c460 and c660 present with matching MD5s -> PASS
            (fw_dir / "rootfs.c460").write_bytes(c460_r)
            (fw_dir / "kernel.c460").write_bytes(c460_k)
            self.assertTrue(fs.check_tapo_images(str(chain), fw_dirs=(str(fw_dir),)))

            # Corrupt c460 rootfs while c660 still matches -> MUST fail
            (fw_dir / "rootfs.c460").write_bytes(b"corrupted")
            self.assertFalse(fs.check_tapo_images(str(chain), fw_dirs=(str(fw_dir),)))

            # Stale plist-doctor cache (>900s) MUST NOT false-pass when refresh fails!
            cache_file = td_path / "plist_doctor_cache.json"
            cache_file.write_text('{"checked": 2, "findings": 0, "items": []}\n', encoding="utf-8")
            old_ts = 1_700_000_000.0
            os.utime(cache_file, (old_ts, old_ts))
            bad_doc = td_path / "bad_doctor.sh"
            bad_doc.write_text("#!/bin/sh\necho 'not-json'\nexit 1\n", encoding="utf-8")
            bad_doc.chmod(0o755)
            val_stale, _ = fs.read_plist_doctor_plane(
                cache=str(cache_file), doctor_script=str(bad_doc), max_age=900, now=old_ts + 2000
            )
            self.assertFalse(fs.plane_is_healthy("plist-doctor", val_stale))
            self.assertIn("stale", str(val_stale))

            # Fresh cache (<=900s) succeeds without running doctor
            val_fresh, det_fresh = fs.read_plist_doctor_plane(
                cache=str(cache_file), doctor_script=str(bad_doc), max_age=900, now=old_ts + 100
            )
            self.assertTrue(fs.plane_is_healthy("plist-doctor", val_fresh))
            self.assertIn("0 findings", det_fresh)

            # Working doctor refreshes expired cache atomically and leaves no .tmp files
            ok_doc = td_path / "ok_doctor.sh"
            ok_doc.write_text(
                '#!/bin/sh\necho \'{"checked": 3, "findings": 0, "items": []}\'\n',
                encoding="utf-8",
            )
            ok_doc.chmod(0o755)
            val_ref, det_ref = fs.read_plist_doctor_plane(
                cache=str(cache_file), doctor_script=str(ok_doc), max_age=900, now=old_ts + 2000
            )
            self.assertTrue(fs.plane_is_healthy("plist-doctor", val_ref))
            self.assertIn("3 plists", det_ref)
            self.assertEqual(list(td_path.glob("*.tmp.*")), [])

            # Future-mtime cache (age < 0, backward clock jump) MUST trigger refresh and fail closed if refresh fails
            os.utime(cache_file, (old_ts + 5000, old_ts + 5000))
            val_future, _ = fs.read_plist_doctor_plane(
                cache=str(cache_file), doctor_script=str(bad_doc), max_age=900, now=old_ts + 2000
            )
            self.assertFalse(fs.plane_is_healthy("plist-doctor", val_future))

            # JSON boolean {"findings": false} MUST NOT satisfy Python (False == 0)
            cache_file.write_text('{"checked": 2, "findings": false}\n', encoding="utf-8")
            os.utime(cache_file, (old_ts, old_ts))
            val_bool, _ = fs.read_plist_doctor_plane(
                cache=str(cache_file), doctor_script=str(bad_doc), max_age=900, now=old_ts + 100
            )
            self.assertFalse(fs.plane_is_healthy("plist-doctor", val_bool))

    def test_fleet_reconcile_missing_capsule_timeout_and_bootout_reload(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "fleet_reconcile", REPO_ROOT / "deliverables" / "scripts" / "fleet_reconcile.py"
        )
        fr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fr)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            missing_cap = str(td_path / "does-not-exist.tar")
            orig_pb, orig_sh = fr.pb, fr.sh
            try:
                # 1. Missing capsule must NOT crash on None[:12] and must NOT report converged
                fr.ACTIONS.clear()
                fr.pb = lambda plist, key, value=None: (
                    missing_cap if key.endswith("CAP_PATH") else "deadbeef"
                )
                fr.r1_broker_md5(plan=True)
                self.assertEqual(len(fr.ACTIONS), 1)
                self.assertIsNone(fr.ACTIONS[0]["fn"])
                self.assertIn("missing", fr.ACTIONS[0]["detail"])
                self.assertNotIn("converged", fr.ACTIONS[0]["detail"])

                # 2. Mismatched capsule MD5 must reload broker via bootout + bootstrap (not kickstart-only)
                real_cap = td_path / "cap.tar"
                real_cap.write_bytes(b"capsule-bytes")
                cmds = []
                fr.ACTIONS.clear()
                fr.pb = lambda plist, key, value=None: (
                    True
                    if value is not None
                    else (str(real_cap) if key.endswith("CAP_PATH") else "oldmd5")
                )

                def fake_sh(cmd, timeout=60):
                    cmds.append(cmd)
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                fr.sh = fake_sh
                fr.r1_broker_md5(plan=False)
                self.assertEqual(len(fr.ACTIONS), 1)
                self.assertIsNotNone(fr.ACTIONS[0]["fn"])
                fr.ACTIONS[0]["fn"]()
                self.assertTrue(any("launchctl bootout" in c for c in cmds), cmds)
                self.assertTrue(any("launchctl bootstrap" in c for c in cmds), cmds)

                # 3. r1_broker_md5 must fail closed (RuntimeError) if both bootstrap and kickstart fail
                fr.ACTIONS.clear()
                fr.sh = lambda cmd, timeout=60: subprocess.CompletedProcess(cmd, 1, "", "denied")
                fr.r1_broker_md5(plan=False)
                with self.assertRaises(RuntimeError):
                    fr.ACTIONS[0]["fn"]()

                # 4. r4_forge timeout on lsof (sh returning None) must not crash with AttributeError
                #    and must fail closed (RuntimeError) when forge stays down after retry
                fr.ACTIONS.clear()
                fr.serving = lambda port, path="/", secs=4: False
                fr.sh = lambda cmd, timeout=60: None
                orig_sleep = fr.time.sleep
                fr.time.sleep = lambda _s: None
                try:
                    fr.r4_forge(plan=False)
                    self.assertEqual(len(fr.ACTIONS), 1)
                    with self.assertRaises(RuntimeError):
                        fr.ACTIONS[0]["fn"]()
                finally:
                    fr.time.sleep = orig_sleep

                # 5. r3_backups must fail closed (RuntimeError) if ports remain down after retries
                fr.ACTIONS.clear()
                orig_port_open = fr.port_open
                fr.port_open = lambda _p: False
                fr.sh = lambda cmd, timeout=60: subprocess.CompletedProcess(cmd, 0, "", "")
                fr.time.sleep = lambda _s: None
                try:
                    fr.r3_backups(plan=False)
                    with self.assertRaises(RuntimeError):
                        fr.ACTIONS[0]["fn"]()
                finally:
                    fr.port_open = orig_port_open
                    fr.time.sleep = orig_sleep

                # 6. r2_pf_rules must not treat a commented-out rule line as an active rule
                fr.ACTIONS.clear()
                pf_anchor = td_path / "pf_anchor_fss"
                first_src, first_dst, first_dport, first_toport = fr.PF_EXPECTED[0]
                commented_rule = (
                    f"# rdr pass on en1 proto tcp from {first_src} to {first_dst} "
                    f"port {first_dport} -> 192.168.4.160 port {first_toport}"
                )
                pf_anchor.write_text(commented_rule, encoding="utf-8")  # intentionally no trailing LF
                orig_anchor = fr.PF_ANCHOR
                captured_text = []

                def fake_pf_sh(cmd, timeout=60):
                    if "pfctl -a fss -s nat" in cmd:
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    if "sudo -n cp '" in cmd:
                        tmp_src = cmd.split("sudo -n cp '", 1)[1].split("'", 1)[0]
                        captured_text.append(Path(tmp_src).read_text(encoding="utf-8"))
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                fr.PF_ANCHOR = str(pf_anchor)
                fr.sh = fake_pf_sh
                try:
                    fr.r2_pf_rules(plan=False)
                    self.assertEqual(len(fr.ACTIONS), 1)
                    fr.ACTIONS[0]["fn"]()
                    self.assertEqual(len(captured_text), 1)
                    lines = captured_text[0].splitlines()
                    expected_uncommented = commented_rule.lstrip("# ")
                    self.assertIn(commented_rule, lines)
                    self.assertIn(expected_uncommented, lines)
                finally:
                    fr.PF_ANCHOR = orig_anchor
            finally:
                fr.pb, fr.sh = orig_pb, orig_sh

    def test_root_proof_beacon_boundaries_and_build_ota_tar_validation(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "root_proof", REPO_ROOT / "deliverables" / "scripts" / "root_proof.py"
        )
        rp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rp)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            blog = td_path / "beacons.log"
            orig_blog = rp.BEACON_LOG
            try:
                rp.BEACON_LOG = str(blog)
                # .51 and uid=01 must NOT match target IP .5 / uid=0
                blog.write_text(
                    "BEACON from=192.168.4.51 stage=start uid=0\n"
                    "BEACON from=192.168.4.5 stage=start uid=01\n",
                    encoding="utf-8",
                )
                chk_no, _ = rp.beacon_uid0("192.168.4.5", 5, {})
                self.assertFalse(chk_no["pass"])

                # Exact .5 + exact uid=0 must PASS
                blog.write_text(
                    blog.read_text(encoding="utf-8")
                    + "BEACON from=192.168.4.5 stage=start uid=0\n",
                    encoding="utf-8",
                )
                chk_yes, _ = rp.beacon_uid0("192.168.4.5", 5, {})
                self.assertTrue(chk_yes["pass"])
            finally:
                rp.BEACON_LOG = orig_blog

            # build_ota_tar.py rejects malformed --render without '='
            probe = td_path / "probe.sh"
            probe.write_text("#!/bin/sh\necho @HOST@\n", encoding="utf-8")
            r_bad = subprocess.run(
                [
                    "python3",
                    str(REPO_ROOT / "deliverables" / "scripts" / "build_ota_tar.py"),
                    "--script",
                    str(probe),
                    "--out-dir",
                    str(td_path / "out"),
                    "--render",
                    "HOST",
                    "--no-aes",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r_bad.returncode, 2, r_bad.stdout + r_bad.stderr)

    def test_check_reference_rust_doctor_stage_wired_and_propagates_failure(self):
        src = CHECK_REF.read_text(encoding="utf-8")
        self.assertIn("doctor) run_doctor ;;", src)
        self.assertIn("run_doctor", src)
        self.assertIn("doctor_real_root", src)
        self.assertIn("doctor_deployment_contract", src)
        self.assertIn("doctor_cli_contract", src)

        run_doctor_fn = _extract_bash_fn(src, "run_doctor")
        # Verify failure on the checked doctor filter still propagates exit 1 under
        # `set -euo pipefail` + `run_doctor || overall=1`.
        script = f"""
set -euo pipefail
TOOLCHAIN="+nightly-2026-08-31"
FIRST_RC="$1"
cargo() {{ return 0; }}
checked_reference_tests() {{
  case "$*" in
    *"--lib -- doctor::tests::") return "$FIRST_RC" ;;
    *) exit 3 ;;
  esac
}}
{run_doctor_fn}
overall=0
run_doctor || overall=1
exit "$overall"
"""
        for code in (0, 1):
            res = subprocess.run(["bash", "-c", script, "doctor", str(code)],
                                 capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, code, res.stderr)

    def test_reference_loopback_does_not_lose_first_failure_in_all_mode(self):
        runner = _extract_bash_fn(CHECK_REF.read_text(), "run_loopback_cli_contracts")
        program = """
set -euo pipefail
TOOLCHAIN_CHANNEL=test
TOOLCHAIN=+test
cargo() { return 7; }
rustup() { echo unexpected; }
""" + runner + """
overall=0
run_loopback_cli_contracts || overall=1
exit "$overall"
"""
        proc = subprocess.run(["bash", "-c", program], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
