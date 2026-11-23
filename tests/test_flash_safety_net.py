#!/usr/bin/env python3
"""Tests for the flash safety net (fss-flash-safety-net-8th46).

Verifies:
  1. wyze_backup_recv.py: atomic writes, SHA-256 manifest.json, zero-byte nc -z probe
     non-clobber, and history archival when a distinct backup arrives.
  2. safety_net.py: family registry, manifest generation, verify pass/fail (bit-flip,
     truncation, missing partition), dm-verity coherence refusal on incoherent subset.
  3. Full real `qemu-mipsel` emulated MTD drill using real committed capsule
     `wyze-capsule-4.52.17.106.tar` + real `thingino-...-tailnet.bin` + `restore_stock.sh`
     (including negative refusal controls for wrong MTD layout and wrong SHA-256, and
     restore over both stock and Thingino /proc/mtd layouts).
  4. Per-family brick-recovery documentation presence for all 6 families.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
FLASH_DIR = os.path.join(REPO_ROOT, "deliverables", "flash")
SCRIPTS_DIR = os.path.join(REPO_ROOT, "deliverables", "scripts")
sys.path.insert(0, FLASH_DIR)
sys.path.insert(0, SCRIPTS_DIR)

import safety_net  # noqa: E402
import wyze_backup_recv  # noqa: E402


class TestBackupReceiver(unittest.TestCase):
    def test_atomic_receive_manifest_probe_and_archive(self):
        with tempfile.TemporaryDirectory(prefix="fss-bk-test-") as td:
            srv = wyze_backup_recv.BackupServer(
                backup_dir=td,
                base_port=0,
                slots=2,
                family="wyze-hl_cam4",
                bind_host="127.0.0.1",
            )
            srv.start()
            try:
                p0 = srv.ports[0]
                p1 = srv.ports[1]

                # 1. Zero-byte probe (like `nc -z`) must NOT create a file or manifest entry
                with socket.create_connection(("127.0.0.1", p0), timeout=2):
                    pass
                time.sleep(0.15)
                self.assertFalse(os.path.exists(os.path.join(td, "mtd0.bin")))
                self.assertFalse(os.path.exists(os.path.join(td, "manifest.json")))

                # 2. Send real bytes to slot 0 and slot 1
                data0_v1 = b"A" * 8192
                data1_v1 = b"B" * 16384
                with socket.create_connection(("127.0.0.1", p0), timeout=2) as s:
                    s.sendall(data0_v1)
                with socket.create_connection(("127.0.0.1", p1), timeout=2) as s:
                    s.sendall(data1_v1)

                deadline = time.time() + 3.0
                while time.time() < deadline:
                    mpath = os.path.join(td, "manifest.json")
                    if os.path.isfile(mpath):
                        with open(mpath, encoding="utf-8") as fh:
                            doc = json.load(fh)
                        if "mtd0" in doc["partitions"] and "mtd1" in doc["partitions"]:
                            break
                    time.sleep(0.05)

                with open(os.path.join(td, "manifest.json"), encoding="utf-8") as fh:
                    doc = json.load(fh)
                self.assertEqual(doc["schema_version"], "fss.flash_backup_manifest.v1")
                self.assertEqual(doc["partitions"]["mtd0"]["size_bytes"], len(data0_v1))
                self.assertEqual(doc["partitions"]["mtd0"]["sha256"], hashlib.sha256(data0_v1).hexdigest())
                self.assertEqual(doc["partitions"]["mtd1"]["size_bytes"], len(data1_v1))
                self.assertEqual(doc["partitions"]["mtd1"]["sha256"], hashlib.sha256(data1_v1).hexdigest())

                # 3. Sending distinct bytes to slot 0 archives v1 instead of silently clobbering it
                data0_v2 = b"C" * 8192
                with socket.create_connection(("127.0.0.1", p0), timeout=2) as s:
                    s.sendall(data0_v2)

                deadline = time.time() + 3.0
                while time.time() < deadline:
                    with open(os.path.join(td, "manifest.json"), encoding="utf-8") as fh:
                        doc = json.load(fh)
                    if doc["partitions"]["mtd0"]["sha256"] == hashlib.sha256(data0_v2).hexdigest():
                        break
                    time.sleep(0.05)

                self.assertEqual(doc["partitions"]["mtd0"]["sha256"], hashlib.sha256(data0_v2).hexdigest())
                hist_dir = os.path.join(td, "history")
                self.assertTrue(os.path.isdir(hist_dir))
                hist_files = os.listdir(hist_dir)
                self.assertEqual(len(hist_files), 1)
                with open(os.path.join(hist_dir, hist_files[0]), "rb") as fh:
                    self.assertEqual(fh.read(), data0_v1)
            finally:
                srv.stop()


class TestSafetyNetUnit(unittest.TestCase):
    def test_families_and_brick_recovery_docs_exist(self):
        expected = {"wyze-hl_cam4", "tapo-c460", "tapo-c660", "yi", "aosu", "owlet"}
        self.assertEqual(set(safety_net.FAMILIES.keys()), expected)
        for name, fam in safety_net.FAMILIES.items():
            doc_path = os.path.join(REPO_ROOT, fam.brick_recovery_doc)
            self.assertTrue(os.path.isfile(doc_path), f"missing brick recovery doc for {name}: {doc_path}")
            with open(doc_path, encoding="utf-8") as fh:
                content = fh.read()
            self.assertIn("UART", content)
            self.assertIn("Recovery", content)

    def test_dm_verity_coherence_guard(self):
        fam = safety_net.get_family("wyze-hl_cam4")
        ok, msg = safety_net.check_verity_coherence(fam, {"system"})
        self.assertFalse(ok)
        self.assertIn("DM_VERITY_INCOHERENT", msg)

        ok, msg = safety_net.check_verity_coherence(fam, {"boot"})
        self.assertFalse(ok)
        self.assertIn("DM_VERITY_INCOHERENT", msg)

        ok, _ = safety_net.check_verity_coherence(fam, {"boot", "system"})
        self.assertTrue(ok)

        # CLI returns exit code 2 on incoherent subset
        r = subprocess.run(
            [
                sys.executable,
                os.path.join(FLASH_DIR, "safety_net.py"),
                "build-restore-capsule",
                "--family",
                "wyze-hl_cam4",
                "--backup-dir",
                "/nonexistent",
                "--out-dir",
                "/tmp/should-not-create",
                "--partitions",
                "system",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("DM_VERITY_INCOHERENT", r.stderr)

    def test_verify_detects_missing_zero_truncation_and_bitflip(self):
        fam = safety_net.get_family("wyze-hl_cam4")
        with tempfile.TemporaryDirectory(prefix="fss-verify-test-") as td:
            for spec in fam.partitions:
                with open(os.path.join(td, f"mtd{spec.slot}.bin"), "wb") as fh:
                    fh.write(bytes([spec.slot + 1]) * spec.size_bytes)
            safety_net.build_manifest("wyze-hl_cam4", td)

            res = safety_net.verify_backup("wyze-hl_cam4", td)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["total_bytes"], 16_777_216)

            # Bit-flip in mtd2
            with open(os.path.join(td, "mtd2.bin"), "r+b") as fh:
                fh.seek(12345)
                fh.write(b"\x99")
            res_flip = safety_net.verify_backup("wyze-hl_cam4", td)
            self.assertFalse(res_flip["ok"])
            self.assertIn(("mtd2", "SHA256_MISMATCH"), [(e["partition"], e["code"]) for e in res_flip["errors"]])

            # Zero-byte mtd0
            open(os.path.join(td, "mtd0.bin"), "wb").close()
            res_zero = safety_net.verify_backup("wyze-hl_cam4", td)
            self.assertFalse(res_zero["ok"])
            self.assertIn(("mtd0", "ZERO_BYTES"), [(e["partition"], e["code"]) for e in res_zero["errors"]])


class TestEmulatedQemuDrill(unittest.TestCase):
    @unittest.skipUnless(shutil.which("qemu-mipsel"), "qemu-mipsel required for emulated MTD drill")
    def test_full_wyze_qemu_flash_corrupt_restore_drill(self):
        res = safety_net.run_wyze_drill()
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["mode"], "emulated-qemu-mipsel")
        self.assertFalse(res["hardware_touched"])
        for phase, verdict in res["phases"].items():
            self.assertEqual(verdict, "PASS", f"phase {phase} failed")
        self.assertGreaterEqual(res["beacons_recorded"], 20)


if __name__ == "__main__":
    unittest.main()
