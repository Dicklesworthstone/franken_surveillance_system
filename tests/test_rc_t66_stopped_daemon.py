"""RC-T66. Recover stopped daemon evidence without importing either live spool."""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

if __package__:
    from .test_rc_t66_native_v2_backup import find_fss_binary, snapshot_tree
else:
    from test_rc_t66_native_v2_backup import find_fss_binary, snapshot_tree


ROOTS = ("control-history", "control-history-pins", "notification-outbox", "notification-outbox-pins")
PROFILE = "reference-native-with-daemon-v2"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def split_archives(test, manifest, history):
    """Independently locate and frame all four committed archives, in order."""
    domain = b"fss.archived_effect_journal.v1"
    tag = len(domain).to_bytes(8, "big") + domain
    offset = start = manifest.index(tag)
    archives = []
    for name in ROOTS:
        ref = history[name]
        begin = offset
        test.assertEqual(manifest[offset:offset+len(tag)], tag)
        offset += len(tag)
        test.assertEqual(manifest[offset:offset+33], b"\x01" + bytes.fromhex(ref["namespace"][7:]))
        offset += 33
        test.assertEqual(int.from_bytes(manifest[offset:offset+8], "big"), ref["sequence"])
        offset += 8
        for _ in range(ref["sequence"]):
            size = int.from_bytes(manifest[offset:offset+8], "big")
            test.assertGreater(size, 0)
            offset += 8 + size
        test.assertEqual(manifest[offset:offset+33], b"\x01" + bytes.fromhex(ref["head"][7:]))
        offset += 33
        archives.append(manifest[begin:offset])
    return manifest[:start], archives, manifest[offset:]


def independent_history(test, site):
    """Check raw spool and canonical record framing independently of FSS."""
    result = {}
    for name in ROOTS:
        root = site / name
        test.assertEqual({p.name for p in root.iterdir()}, {"LOCK", "objects", "staging", "verified"})
        test.assertEqual((root / "LOCK").stat().st_size, 0)
        test.assertFalse(list((root / "staging").iterdir()))
        records = {}
        total = 0
        for file in (root / "objects").iterdir():
            raw = file.read_bytes()
            total += len(raw)
            test.assertEqual(raw[:12], b"FSSSPOOL\x01\x00\x01\x00")
            test.assertEqual(int.from_bytes(raw[12:20], "little"), len(raw) - 52)
            body = raw[52:]
            test.assertEqual(raw[20:52].hex(), file.name)
            test.assertEqual(digest(body), "sha256:" + file.name)
            test.assertEqual((root / "verified" / file.name).read_bytes(), b"")
            domain = b"fss.runtime_effect_journal_record.v1"
            test.assertEqual(body[:8+len(domain)], len(domain).to_bytes(8, "big") + domain)
            offset = 8 + len(domain)
            test.assertEqual(body[offset], 1)
            namespace = "sha256:" + body[offset+1:offset+33].hex()
            seq = int.from_bytes(body[offset+33:offset+41], "big")
            test.assertNotIn(seq, records)
            previous = body[offset+41:offset+42]
            test.assertEqual(previous, bytes([int(seq != 1)]))
            prior = body[offset+42:offset+75] if seq != 1 else b""
            records[seq] = (file.name, namespace, prior)
        test.assertEqual(len(list((root / "verified").iterdir())), len(records))
        test.assertGreater(len(records), 0)
        for seq in range(1, len(records)+1):
            test.assertEqual(records[seq][1], records[1][1])
            if seq > 1:
                test.assertEqual(records[seq][2], b"\x01" + bytes.fromhex(records[seq-1][0]))
        result[name] = {
            "namespace": records[1][1], "sequence": len(records),
            "head": "sha256:" + records[len(records)][0], "source_bytes": total,
        }
    return result


class StoppedDaemonBackup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fss = find_fss_binary()
        cls.daemon = Path(os.environ.get("FSS_DAEMON_BIN", cls.fss.with_name("fss-daemon")))
        if not cls.daemon.is_file():
            raise FileNotFoundError("installed fss-daemon required")

    def setUp(self):
        self.attempts = 0
        self.diagnostics = []
        temp = tempfile.TemporaryDirectory(prefix="fss-t66-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.site = self.root / "source"
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        self.disconnected = f"rtsp://127.0.0.1:{sock.getsockname()[1]}/live"
        self.cli("quickstart", self.disconnected,
                 "--root", self.site, "--site", "site:t66", "--no-model")

    def cli(self, *args, refuse=False):
        started = time.monotonic_ns()
        result = subprocess.run([self.fss, *args, "--json"], capture_output=True,
                                cwd=self.root, timeout=40, check=False)
        reply = json.loads(result.stdout)
        self.attempts += 1
        self.diagnostics.append(dict(
            attempt=self.attempts,
            operation=".".join(args[:2]) if args[0] == "backup" else args[0],
            elapsed_us=(time.monotonic_ns() - started) // 1000,
            stdout_bytes=len(result.stdout), stderr_bytes=len(result.stderr),
            exit=result.returncode, error=reply.get("error_id"),
            peak_child_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        ))
        if args[0] == "backup":
            self.assertFalse(os.fsencode(self.root) in result.stdout + result.stderr)
        self.assertEqual(result.returncode != 0, refuse,
                         (args[:2], result.returncode, reply.get("error_id"), reply.get("reason")))
        return reply

    def tearDown(self):
        if os.environ.get("FSS_T66_REPORT"):
            with Path(os.environ["FSS_T66_REPORT"]).open("a", encoding="utf-8") as stream:
                for row in self.diagnostics:
                    print(json.dumps(dict(test=self._testMethodName, **row), sort_keys=True), file=stream)

    def drain(self, site=None):
        site = site or self.site
        proc = subprocess.run([self.daemon, "run", "--manifest", site / "site.json", "--root", site,
                               "--once-ticks", "8", "--tick-ms", "30", "--json"],
                              capture_output=True, timeout=45, check=True, cwd=self.root)
        stop = json.loads(proc.stdout)
        self.assertEqual(stop["schema"], "fss.daemon_shutdown.v1")
        self.assertEqual((stop["active_tasks"], stop["leaked_obligations"]), (0, 0))

    def plan(self, site, *extra, refuse=False):
        before = snapshot_tree(site)
        reply = self.cli("backup", "plan", "--root", site, "--allow-originals", *extra, refuse=refuse)
        self.assertEqual(before, snapshot_tree(site))
        return reply

    def journal_views(self, site, history, *, copied=False, site_id="site:t66"):
        before = snapshot_tree(site)
        totals = {}
        for name, field in (("control-history", "automatic_replay"),
                            ("notification-outbox", "automatic_dispatch")):
            proc = subprocess.run([self.daemon, name, "--root", site, "--site-id", site_id,
                                   "--json"], capture_output=True, cwd=self.root,
                                  timeout=30, check=False)
            doc = json.loads(proc.stdout)
            if copied:
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(doc["error_id"], "ERR-OP-RECONCILIATION-REQUIRED-001")
                continue
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(doc[field])
            self.assertEqual(doc["head_sequence"], history[name]["sequence"])
            self.assertEqual(doc["head_root"], history[name]["head"])
            totals[name] = doc["total_entries"]
        self.assertEqual(snapshot_tree(site), before)
        return totals

    def test_two_stops_preserve_both_custodians_as_history(self):
        self.assertEqual(self.plan(self.site)["profile"], "reference-native-v2")
        last_seq = 0
        for stop in (1, 2):
            self.drain()
            before = snapshot_tree(self.site)
            history = independent_history(self, self.site)
            totals = self.journal_views(self.site, history)
            original = self.cli("status", "--root", self.site)
            plan = self.plan(self.site)
            self.assertEqual(plan["profile"], PROFILE)
            self.assertEqual(plan["daemon_history"]["journals"], history)
            self.assertFalse(plan["daemon_history"]["dispatch_authorized"])
            self.assertEqual(plan["daemon_history"]["generations"], 1)
            self.assertIsNone(plan["daemon_history"]["previous_digest"])
            self.assertEqual(plan["daemon_history"]["controls"], totals["control-history"])
            self.assertEqual(plan["daemon_history"]["notifications"], totals["notification-outbox"])
            self.assertTrue(set(ROOTS).issubset(plan["supported_roots"]))
            pin = plan["manifest_digest"]
            self.assertGreater(plan["source_anchor"]["capsuleSequence"], last_seq)
            last_seq = plan["source_anchor"]["capsuleSequence"]
            self.assertEqual(last_seq, original["anchor"]["commit_sequence"])
            self.assertEqual(plan["source_ledger_root"], original["anchor"]["ledger_root"])
            bundle, restored = self.root / f"bundle-{stop}", self.root / f"restored-{stop}"
            made = self.cli("backup", "create", "--root", self.site, "--bundle", bundle,
                            "--approve", pin, "--allow-originals")
            self.assertEqual(snapshot_tree(self.site), before)
            self.assertEqual(made["manifest_digest"], pin)
            self.assertEqual(digest((bundle / "MANIFEST").read_bytes()), pin)
            self.diagnostics[-1].update(
                source_sequence=last_seq, manifest_digest=pin, history=history,
                source_bytes=plan["total_bytes"], manifest_bytes=(bundle / "MANIFEST").stat().st_size)
            self.assertNotIn(os.fsencode(self.site), (bundle / "MANIFEST").read_bytes())
            with self.offline(self.site):
                common = ("--bundle", bundle, "--expect", pin, "--allow-originals")
                verified = self.cli("backup", "inspect", *common)
                receipt = self.cli("backup", "restore", "--root", restored, *common)
                self.assertTrue(receipt["restoration"]["alert_effects_disabled"])
                self.assertFalse(receipt["restoration"]["effect_reconciliation_performed"])
                self.assertTrue((restored / "LAYOUT").is_file())
                self.assertFalse((restored / "RESTORE_INCOMPLETE").exists())
                for name in ROOTS:
                    self.assertFalse((restored / name).exists())
                    self.assertFalse((bundle / "payload" / name).exists())
                self.cli("backup", "restore", "--root", restored, *common, refuse=True)
                status = self.cli("status", "--root", restored)
                self.diagnostics[-1]["first_recovered_query"] = True
                self.assertEqual(status["anchor"]["commit_sequence"], last_seq + 1)
                for key in ("sensors", "coverage_witness_sources", "native_coverage", "imports",
                            "events", "obligations", "effects", "standing_alerts"):
                    self.assertEqual(status[key], original[key], key)
                replay = self.plan(restored)
                for observed in [made, verified, receipt, replay]:
                    self.assertEqual(observed["daemon_history"], plan["daemon_history"])
            self.assertEqual(snapshot_tree(self.site), before)

    def test_new_daemon_after_restore_cannot_replace_its_predecessor(self):
        self.drain()
        site = self.site
        generations = []
        namespaces = set()
        with contextlib.ExitStack() as parked:
            for generation in (1, 2, 3):
                original = independent_history(self, site)
                self.journal_views(site, original)
                for identity in original.values():
                    self.assertNotIn(identity["namespace"], namespaces)
                    namespaces.add(identity["namespace"])
                before = snapshot_tree(site)
                plan = self.plan(site)
                history = plan["daemon_history"]
                self.assertEqual(history["generations"], generation)
                self.assertEqual(history["journals"], original)
                self.assertEqual(history["previous_digest"], generations[-1] if generations else None)
                self.assertNotIn(history["history_digest"], generations)
                generations.append(history["history_digest"])
                bundle = self.root / f"generation-{generation}"
                dest = self.root / f"restore-{generation}"
                pin = plan["manifest_digest"]
                self.cli("backup", "create", "--root", site, "--bundle", bundle,
                         "--approve", pin, "--allow-originals")
                self.assertEqual(before, snapshot_tree(site))
                moved = self.root / f"parked-{generation}"
                site.rename(moved)
                parked.callback(moved.rename, site)
                receipt = self.cli("backup", "restore", "--root", dest, "--bundle", bundle,
                                   "--expect", pin, "--allow-originals")
                self.assertTrue(receipt["restoration"]["alert_effects_disabled"])
                self.assertEqual(receipt["daemon_history"], history)
                self.assertEqual(self.plan(dest)["daemon_history"], history)
                self.assertFalse(any((dest / name).exists() for name in ROOTS))
                if generation < 3:
                    self.drain(dest)
                    with contextlib.ExitStack() as removed:
                        for name in (*ROOTS, "run"):
                            path = dest / name
                            if path.exists():
                                aside = self.root / f"removed-{name}"
                                path.rename(aside)
                                removed.callback(aside.rename, path)
                        refusal = self.plan(dest, refuse=True)
                        self.assertEqual(refusal["error_id"], "ERR-BACKUP-RECOVERY-001")
                site = dest

    @contextlib.contextmanager
    def offline(self, path):
        parked = self.root / "offline"
        path.rename(parked)
        try:
            yield
        finally:
            parked.rename(path)

    def test_raw_copy_missing_tree_and_foreign_lock_cannot_replace_history(self):
        self.drain()
        before = snapshot_tree(self.site)
        replica = self.root / "copy"
        shutil.copytree(self.site, replica)
        history = independent_history(self, self.site)
        self.journal_views(self.site, history)
        self.journal_views(replica, history, copied=True)
        self.plan(replica, refuse=True)
        for name in ROOTS:
            path = self.site / name
            with self.offline(path):
                self.plan(self.site, refuse=True)
            with self.offline(path / "LOCK"):
                (path / "LOCK").touch()
                try:
                    self.plan(self.site, refuse=True)
                finally:
                    (path / "LOCK").rename(self.root / (name + "-substitution"))
            self.assertEqual(before, snapshot_tree(self.site))
            self.journal_views(self.site, history)

    def test_writer_fences_are_all_required_and_released_on_refusal(self):
        self.drain()
        before = snapshot_tree(self.site)
        for name in ROOTS:
            with (self.site / name / "LOCK").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                refusal = self.plan(self.site, refuse=True)
                self.assertEqual(refusal["error_id"], "ERR-BACKUP-LOCKED-001")
            self.assertEqual(self.plan(self.site)["profile"], PROFILE)
        self.assertEqual(snapshot_tree(self.site), before)

    def test_exact_inventory_and_a_stale_approval(self):
        self.drain()
        plan = self.plan(self.site)
        history = independent_history(self, self.site)
        files = plan["file_count"] + sum(2 * r["sequence"] + 1 for r in history.values())
        size = plan["total_bytes"] + sum(r["source_bytes"] for r in history.values())
        for limit, need in (("--max-files", files), ("--max-total-bytes", size)):
            exact = self.plan(self.site, limit, str(need))
            self.assertEqual(exact["manifest_digest"], plan["manifest_digest"])
            short = self.plan(self.site, limit, str(need - 1), refuse=True)
            self.assertEqual(short["error_id"], "ERR-BACKUP-LIMIT-001")
        self.drain()
        before = snapshot_tree(self.site)
        bundle = self.root / "stale"
        stale = self.cli("backup", "create", "--root", self.site, "--bundle", bundle,
                         "--approve", plan["manifest_digest"], "--allow-originals", refuse=True)
        self.assertEqual(stale["error_id"], "ERR-BACKUP-PIN-001")
        self.assertFalse((bundle / "MANIFEST").exists())
        self.assertNotEqual(self.plan(self.site)["manifest_digest"], plan["manifest_digest"])
        self.assertEqual(snapshot_tree(self.site), before)

    def test_valid_foreign_keeper_cannot_replace_an_approved_archive(self):
        def save(path, name):
            self.drain(path)
            history = independent_history(self, path)
            plan = self.plan(path)
            bundle = self.root / name
            self.cli("backup", "create", "--root", path, "--bundle", bundle,
                     "--approve", plan["manifest_digest"], "--allow-originals")
            raw = (bundle / "MANIFEST").read_bytes()
            self.assertEqual(digest(raw), plan["manifest_digest"])
            return bundle, raw, split_archives(self, raw, history)

        second = self.root / "other"
        self.cli("quickstart", self.disconnected, "--site", "site:t66",
                 "--no-model", "--root", second)
        bundle, raw, (prefix, parts, suffix) = save(self.site, "own")
        _, _, (_, foreign, _) = save(second, "different")
        before = snapshot_tree(self.site)
        self.assertEqual(prefix[-32:], bytes(32))
        for i, part in enumerate(parts):
            self.assertNotEqual(part, foreign[i])
        with self.offline(self.site), self.subTest(stage="isolated"):
            def reject(data, label, expected=None):
                (bundle / "MANIFEST").write_bytes(data)
                args = ("--bundle", bundle, "--expect", expected or digest(data), "--allow-originals")
                dest = self.root / ("rejected-" + label)
                for action, extra in (("inspect", ()), ("restore", ("--root", dest))):
                    refusal = self.cli("backup", action, *args, *extra, refuse=True)
                    self.assertIn(refusal["error_id"], {"ERR-BACKUP-VERIFY-001", "ERR-BACKUP-PIN-001",
                                                        "ERR-BACKUP-LIMIT-001"})
                    self.assertFalse((dest / "LAYOUT").exists())

            reject(raw, "changed-pin", digest(raw + b"x"))
            for i in range(4):
                changed = parts.copy()
                changed[i] = foreign[i]
                reject(prefix + b"".join(changed) + suffix, f"foreign-{i}")
                reject(prefix + b"".join(parts[:i] + parts[i+1:]) + suffix, f"missing-{i}")
            # These have complete, individually valid journal/pin pairs. Even a
            # newly computed external pin must not suffice for semantic replay.
            reject(prefix + b"".join(parts[2:] + parts[:2]) + suffix, "role")
            reject(prefix + b"".join(foreign) + suffix, "origin")
            reject(prefix[:-1] + b"\x01" + b"".join(parts) + suffix, "review-count")
            (bundle / "MANIFEST").write_bytes(raw)
            self.cli("backup", "inspect", "--bundle", bundle, "--expect", digest(raw),
                     "--allow-originals")
        self.assertEqual(snapshot_tree(self.site), before)
        self.assertEqual(self.plan(self.site)["manifest_digest"], digest(raw))

    def test_missing_markers_foreign_file_and_omitted_history(self):
        self.drain()
        before = snapshot_tree(self.site)
        for name in ROOTS:
            root = self.site / name
            for folder in ("objects", "verified"):
                child = next((root / folder).iterdir())
                with self.offline(child):
                    self.plan(self.site, refuse=True)
            for folder in ("staging", "verified", "objects", ""):
                foreign = root / folder / "unclaimed"
                foreign.touch()
                try:
                    self.plan(self.site, refuse=True)
                finally:
                    foreign.rename(self.root / f"{name}-{folder}-residue")
        with contextlib.ExitStack() as parked:
            for name in (*ROOTS, "run"):
                path = self.site / name
                if path.exists():
                    dest = self.root / name
                    path.rename(dest)
                    parked.callback(dest.rename, path)
            refusal = self.plan(self.site, refuse=True)
            self.assertEqual(refusal["error_id"], "ERR-BACKUP-RECOVERY-001")
        self.assertEqual(snapshot_tree(self.site), before)
        self.assertEqual(self.plan(self.site)["profile"], PROFILE)


if __name__ == "__main__":
    unittest.main()
