#!/usr/bin/env python3
"""Tests for Wyze reboot-resilience and fleet staging fixes.

Covers the 4 live failures observed after the mac-studio reboot:
  1. wyze_mitm_up.sh --stage-only stages the real committed capsule (with Upgrade/busybox)
     and 16 MiB Thingino image instead of a 20-byte sleep stub, and replaces a stale stub.
  2. wyze_tunnel_supervise.sh derives CAP dynamically from broker plist CAP_PATH (no
     hardcoded 4.52.17.100.tar -> 404 drift).
  3. tftp_serve.py auto-creates missing --dir on startup.
  4. wyze_ota_arm.sh passes bash -n and has no escaped-quote typo in the payload mirror loop.
  5. com.jeffreyemanuel.fss-backup-recv.plist is valid XML and points --dir outside /tmp.
"""
import hashlib
import os
import plistlib
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "deliverables", "scripts")
FW_DIR = os.path.join(REPO_ROOT, "deliverables", "firmware")
LAUNCHD_DIR = os.path.join(REPO_ROOT, "deliverables", "launchd")


class TestWyzeStagingResilience(unittest.TestCase):
    def test_wyze_mitm_up_stage_only_stages_real_capsule_and_image(self):
        with tempfile.TemporaryDirectory(prefix="fss-stage-test-") as td:
            env = os.environ.copy()
            env["CAP_DIR"] = td
            env["CAP_PATH"] = "wuv2/upgrade/HL_CAM4/firmware/4.52.17.106.tar"
            r = subprocess.run(
                ["bash", os.path.join(SCRIPTS_DIR, "wyze_mitm_up.sh"), "--stage-only"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            served = os.path.join(td, env["CAP_PATH"])
            img = os.path.join(td, "img.bin")
            self.assertTrue(os.path.isfile(served))
            self.assertTrue(os.path.isfile(img))
            with tarfile.open(served, "r") as tf:
                names = tf.getnames()
                self.assertIn("Upgrade/busybox", names)
                self.assertIn("Upgrade/upgraderun.sh", names)
            self.assertEqual(os.path.getsize(img), 16_777_216)
            want_sha = "033eb3643fdb2d2b26112c92d594a4366f23e073114c85b6a528407164f48e21"
            with open(img, "rb") as fh:
                self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), want_sha)

            # Now overwrite served capsule with a 20-byte stub tar (no busybox) and verify auto-heal
            with tarfile.open(served, "w") as tf:
                import io
                ti = tarfile.TarInfo("Upgrade/upgraderun.sh")
                blob = b"#!/bin/sh\nsleep 120\n"
                ti.size = len(blob)
                tf.addfile(ti, io.BytesIO(blob))
            r2 = subprocess.run(
                ["bash", os.path.join(SCRIPTS_DIR, "wyze_mitm_up.sh"), "--stage-only"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            with tarfile.open(served, "r") as tf:
                self.assertIn("Upgrade/busybox", tf.getnames())

    def test_wyze_tunnel_supervise_derives_cap_from_plist(self):
        with tempfile.TemporaryDirectory(prefix="fss-tun-test-") as td:
            plist_path = os.path.join(td, "broker.plist")
            with open(plist_path, "wb") as fh:
                plistlib.dump(
                    {
                        "Label": "com.jeffreyemanuel.wyze-broker",
                        "EnvironmentVariables": {
                            "CAP_PATH": "wuv2/upgrade/HL_CAM4/firmware/4.52.17.106.tar",
                        },
                    },
                    fh,
                )
            env = os.environ.copy()
            env["PLIST"] = plist_path
            env.pop("CAP", None)
            r = subprocess.run(
                ["bash", os.path.join(SCRIPTS_DIR, "wyze_tunnel_supervise.sh"), "--print-cap"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "4.52.17.106.tar")

    def test_tftp_serve_creates_missing_dir(self):
        with tempfile.TemporaryDirectory(prefix="fss-tftp-test-") as td:
            tftp_dir = os.path.join(td, "nested", "tftp")
            self.assertFalse(os.path.exists(tftp_dir))
            # Pick a free UDP port
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()

            proc = subprocess.Popen(
                [
                    sys.executable,
                    os.path.join(SCRIPTS_DIR, "tftp_serve.py"),
                    "--dir",
                    tftp_dir,
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    str(port),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # Wait until tftp_serve.py prints its bound listener line so the UDP socket is listening.
                assert proc.stdout is not None
                banner = proc.stdout.readline()
                self.assertIn("tftp on", banner, f"unexpected tftp_serve stdout: {banner!r}")
                self.assertTrue(os.path.isdir(tftp_dir))

                # Real RRQ round-trip check
                with open(os.path.join(tftp_dir, "hello.txt"), "wb") as fh:
                    fh.write(b"ok-tftp")
                cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    cli.settimeout(2.0)
                    cli.sendto(b"\x00\x01hello.txt\x00octet\x00", ("127.0.0.1", port))
                    pkt, _ = cli.recvfrom(1024)
                finally:
                    cli.close()
                self.assertEqual(pkt[:4], b"\x00\x03\x00\x01")
                self.assertEqual(pkt[4:], b"ok-tftp")
            finally:
                proc.terminate()
                proc.wait(timeout=3)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_wyze_ota_arm_syntax_and_no_escaped_quote_bug(self):
        script = os.path.join(SCRIPTS_DIR, "wyze_ota_arm.sh")
        r = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(script, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn('\\"wyze-stage2.sh', text)
        self.assertIn('"wyze-stage2.sh:fss/stage2.sh"', text)

    def test_backup_recv_plist_is_persistent_off_tmp(self):
        plist_path = os.path.join(LAUNCHD_DIR, "com.jeffreyemanuel.fss-backup-recv.plist")
        with open(plist_path, "rb") as fh:
            doc = plistlib.load(fh)
        args = doc["ProgramArguments"]
        self.assertIn("--dir", args)
        dir_val = args[args.index("--dir") + 1]
        self.assertFalse(dir_val.startswith("/tmp"), f"backup dir must NOT be under /tmp: {dir_val}")
        self.assertIn("flash-images/wyze-hl_cam4", dir_val)


if __name__ == "__main__":
    unittest.main()
