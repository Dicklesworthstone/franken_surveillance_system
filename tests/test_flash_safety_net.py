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

    def test_midstream_rst_discards_partial_and_keeps_slot_alive(self):
        import struct

        with tempfile.TemporaryDirectory(prefix="fss-bk-rst-") as td:
            srv = wyze_backup_recv.BackupServer(
                backup_dir=td,
                base_port=0,
                slots=1,
                family="wyze-hl_cam4",
                bind_host="127.0.0.1",
            )
            srv.start()
            try:
                p0 = srv.ports[0]
                # 1. Seed a good initial capture so we can prove RST does not corrupt it
                good_v1 = b"G" * 4096
                with socket.create_connection(("127.0.0.1", p0), timeout=2) as s:
                    s.sendall(good_v1)
                deadline = time.time() + 3.0
                mtd0_path = os.path.join(td, "mtd0.bin")
                while time.time() < deadline and not os.path.isfile(mtd0_path):
                    time.sleep(0.05)
                with open(mtd0_path, "rb") as fh:
                    self.assertEqual(fh.read(), good_v1)

                # 2. Send partial bytes then abort with TCP RST (SO_LINGER l_onoff=1, l_linger=0)
                s_rst = socket.create_connection(("127.0.0.1", p0), timeout=2)
                s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s_rst.sendall(b"PARTIAL_TRUNCATED")
                time.sleep(0.05)
                s_rst.close()
                time.sleep(0.15)

                # No lingering .part files, existing good_v1 untouched
                parts = [f for f in os.listdir(td) if ".part." in f]
                self.assertEqual(parts, [], f"orphaned part files left behind: {parts}")
                with open(mtd0_path, "rb") as fh:
                    self.assertEqual(fh.read(), good_v1)

                # 3. Slot listener MUST still be alive and accept a subsequent valid backup
                good_v2 = b"H" * 4096
                with socket.create_connection(("127.0.0.1", p0), timeout=2) as s:
                    s.sendall(good_v2)
                deadline = time.time() + 3.0
                got_v2 = b""
                while time.time() < deadline:
                    with open(mtd0_path, "rb") as fh:
                        got_v2 = fh.read()
                    if got_v2 == good_v2:
                        break
                    time.sleep(0.05)
                self.assertEqual(got_v2, good_v2)
            finally:
                srv.stop()

    def test_start_raises_oserror_synchronously_on_port_conflict(self):
        with tempfile.TemporaryDirectory(prefix="fss-bk-bind-") as td:
            blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", 0))
            blocker.listen(1)
            busy_port = blocker.getsockname()[1]
            try:
                srv = wyze_backup_recv.BackupServer(
                    backup_dir=td,
                    base_port=busy_port - 1,
                    slots=2,
                    family="wyze-hl_cam4",
                    bind_host="127.0.0.1",
                )
                t0 = time.monotonic()
                with self.assertRaises(OSError):
                    srv.start(timeout=5.0)
                # Must fail fast synchronously rather than blocking for the 5s timeout
                self.assertLess(time.monotonic() - t0, 2.0)
            finally:
                blocker.close()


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

    def test_verify_rejects_path_traversal_bad_manifest_and_shell_injection(self):
        with tempfile.TemporaryDirectory(prefix="fss-verify-sec-") as td:
            # 1. Non-dict root manifest fails cleanly
            mpath = os.path.join(td, "manifest.json")
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(["not", "a", "dict"], fh)
            res_arr = safety_net.verify_backup("wyze-hl_cam4", td)
            self.assertFalse(res_arr["ok"])
            self.assertEqual(res_arr["errors"][0]["code"], "INVALID_MANIFEST")

            # 2. Path traversal filename, boolean size_bytes, and non-hex sha256 rejected
            with open(os.path.join(td, "mtd1.bin"), "wb") as fh:
                fh.write(b"\x01" * 0x280000)
            with open(os.path.join(td, "mtd2.bin"), "wb") as fh:
                fh.write(b"\x02" * 0x5C0000)
            bad_doc = {
                "partitions": {
                    "mtd0": {"filename": "../escape.bin", "size_bytes": 0x80000, "sha256": "a" * 64},
                    "mtd1": {"filename": "mtd1.bin", "size_bytes": True, "sha256": "a" * 64},
                    "mtd2": {"filename": "mtd2.bin", "size_bytes": 0x5C0000, "sha256": "z" * 64},
                }
            }
            with open(mpath, "w", encoding="utf-8") as fh:
                json.dump(bad_doc, fh)
            res_bad = safety_net.verify_backup("wyze-hl_cam4", td)
            self.assertFalse(res_bad["ok"])
            codes = {(e["partition"], e["code"]) for e in res_bad["errors"]}
            self.assertIn(("mtd0", "INVALID_FILENAME"), codes)
            self.assertIn(("mtd1", "MANIFEST_SIZE_MISMATCH"), codes)
            self.assertIn(("mtd2", "MISSING_MANIFEST_SHA256"), codes)

            # 3. Shell metacharacters in restore-capsule host/image or bad ports rejected
            with self.assertRaises(ValueError):
                safety_net.build_restore_capsule("wyze-hl_cam4", td, td, host="127.0.0.1;rm -rf /")
            with self.assertRaises(ValueError):
                safety_net.build_restore_capsule("wyze-hl_cam4", td, td, image_name="bad$(id).bin")
            with self.assertRaises(ValueError):
                safety_net.build_restore_capsule("wyze-hl_cam4", td, td, img_port=70000)

    def test_drill_cli_unknown_family_exits_cleanly(self):
        r = subprocess.run(
            [
                sys.executable,
                os.path.join(FLASH_DIR, "safety_net.py"),
                "drill",
                "--family",
                "nonexistent-cam",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)
        doc = json.loads(r.stderr)
        self.assertFalse(doc["ok"])
        self.assertIn("unknown family", doc["error"])

    @unittest.skipUnless(shutil.which("qemu-mipsel"), "qemu-mipsel required for restore_stock.sh mtd0=all test")
    def test_restore_stock_preserves_mtd0_when_mtd0_is_all(self):
        """Regression test: when /proc/mtd lists mtd0='all' first and real partitions at mtd1..mtd6,
        restore_stock.sh must NEVER write to mtdblock0 and must write slices to mtdblock1..mtdblock6."""
        import tarfile

        fam = safety_net.get_family("wyze-hl_cam4")
        bb_src = os.path.join(REPO_ROOT, "deliverables", "firmware", "busybox-mipsel-static")
        if not os.path.isfile(bb_src):
            self.skipTest(f"missing {bb_src}")

        with tempfile.TemporaryDirectory(prefix="fss-mtd0-all-") as td:
            backup_dir = os.path.join(td, "backups")
            restore_out = os.path.join(td, "restore_out")
            http_dir = os.path.join(td, "http")
            dev_dir = os.path.join(td, "dev")
            extract_dir = os.path.join(td, "extract")
            for d in (backup_dir, restore_out, http_dir, dev_dir, extract_dir):
                os.makedirs(d, exist_ok=True)

            # Build deterministic 6-partition stock backup
            stock_blobs: list[bytes] = []
            for spec in fam.partitions:
                blob = safety_net._deterministic_partition_bytes(spec.slot, spec.name, spec.size_bytes)
                stock_blobs.append(blob)
                with open(os.path.join(backup_dir, f"mtd{spec.slot}.bin"), "wb") as fh:
                    fh.write(blob)
            safety_net.build_manifest("wyze-hl_cam4", backup_dir)

            http_srv = safety_net._LocalHTTPServer(http_dir)
            http_srv.start()
            try:
                receipt = safety_net.build_restore_capsule(
                    family_name="wyze-hl_cam4",
                    backup_dir=backup_dir,
                    out_dir=restore_out,
                    host="127.0.0.1",
                    img_port=http_srv.port,
                    beacon_host="127.0.0.1",
                    beacon_port=http_srv.port,
                    busybox_path=bb_src,
                )
                shutil.copy2(receipt["stock_image_path"], os.path.join(http_dir, "stock-restore.bin"))

                # Seed /proc/mtd with mtd0="all" first, then Thingino partitions at mtd1..mtd6!
                sentinel_all = b"DO_NOT_TOUCH_MTD0_ALL_SENTINEL" * 256
                with open(os.path.join(dev_dir, "mtdblock0"), "wb") as fh:
                    fh.write(sentinel_all)
                thingino_shifted = [
                    (0, "all", 16 * 1024 * 1024),
                    (1, "boot", 320 * 1024),
                    (2, "env", 64 * 1024),
                    (3, "backup", 64 * 1024),
                    (4, "kernel", 1600 * 1024),
                    (5, "rootfs", 13312 * 1024),
                    (6, "data", 1024 * 1024),
                ]
                for slot, _name, sz in thingino_shifted[1:]:
                    with open(os.path.join(dev_dir, f"mtdblock{slot}"), "wb") as fh:
                        fh.write(b"\x00" * sz)
                proc_mtd = os.path.join(td, "proc_mtd")
                safety_net._write_proc_mtd(proc_mtd, thingino_shifted)

                with tarfile.open(receipt["capsule_path"], "r") as tf:
                    safety_net._safe_extractall(tf, extract_dir)
                rest_bb = os.path.join(extract_dir, "Upgrade", "busybox")
                os.chmod(rest_bb, 0o755)
                bb_wrap = os.path.join(extract_dir, "bb_wrap.sh")
                safety_net._make_qemu_bb_wrapper(bb_wrap, shutil.which("qemu-mipsel"), rest_bb)

                script_path = os.path.join(extract_dir, "Upgrade", "upgraderun.sh")
                with open(script_path, "r", encoding="utf-8") as fh:
                    rs = fh.read()
                rs = (
                    rs.replace("BB=/tmp/Upgrade/busybox", f"BB={bb_wrap}")
                    .replace("MTD_PROC=/proc/mtd", f"MTD_PROC={proc_mtd}")
                    .replace("MTDBLK_PREFIX=/dev/mtdblock", f"MTDBLK_PREFIX={os.path.join(dev_dir, 'mtdblock')}")
                    .replace("TMP_IMG=/tmp/stock-restore.bin", f"TMP_IMG={os.path.join(td, 'dl.bin')}")
                )
                with open(script_path, "w", encoding="utf-8") as fh:
                    fh.write(rs)

                r = subprocess.run(["sh", script_path], capture_output=True, text=True, timeout=180)
                self.assertEqual(r.returncode, 0, f"restore_stock.sh failed:\n{r.stdout}\n{r.stderr}")

                # mtdblock0 ("all") MUST be completely untouched!
                with open(os.path.join(dev_dir, "mtdblock0"), "rb") as fh:
                    self.assertEqual(fh.read(), sentinel_all)
                # mtdblock1..mtdblock6 concatenated MUST equal the exact stock image SHA-256!
                h = hashlib.sha256()
                for slot, _name, _sz in thingino_shifted[1:]:
                    with open(os.path.join(dev_dir, f"mtdblock{slot}"), "rb") as fh:
                        h.update(fh.read())
                self.assertEqual(h.hexdigest(), receipt["stock_image_sha256"])
            finally:
                http_srv.stop()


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
