"""RC-T188. Exercise the installed advisory journal with independent historical bytes."""

import concurrent.futures
import hashlib
import json
import os
import tempfile
import time
import unittest
from decimal import Decimal
from pathlib import Path

from scripts.verify_agent_reply import strict_json
from tests.installed_contract import InstalledContract

ID = "memory:oak"
SUBJECT = "zone:tree"
CLAIM = "private-leaves"
AT = 1_700_000_000_000_000_000
DAY = 86_400_000_000_000
QUERY = ("query", "--now-ns", str(AT + 10 * DAY))
INVERT = ("invert", "--id", ID, "--reason", "private-rule")
COMPARE = ("reconcile", "--subject", SUBJECT, "--observed", "flowers")
READ = "ERR-MEMORY-READ-001"
CHANGED = "ERR-MEMORY-DUPLICATE-CONFLICT-001"
BUSY = "ERR-MEMORY-LOCKED-001"


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def bytestring(raw):
    return len(raw).to_bytes(8, "big") + raw


def replay_head(raw):
    """Reconstruct the canonical linkage independently of the deployed reader."""
    head = None
    linked = False
    for line in raw.splitlines():
        doc = strict_json(line)
        old = "format" not in doc
        if old and linked:
            raise ValueError("unlinked append")
        if old:
            source = "legacy_unspecified"
            body = line
        else:
            linked = True
            if doc["format"] != "fss-operational-memory-entry/v2" or doc["previousHead"] != head:
                raise ValueError("incorrect previous head")
            source = doc["clockSource"]
            body = line.rsplit(b',"format":', 1)[0] + b"}"
            if len(strict_json(body)) != 10:
                raise ValueError("unexpected advisory payload")
        prefix = b"\0" if head is None else b"\1" + bytestring(bytes.fromhex(head[7:]))
        head = sha(bytestring(b"fss.cli_memory_entry.v2") + prefix + bytes([old])
                   + bytestring(source.encode()) + bytestring(body))
        if not old and doc["entryDigest"] != head:
            raise ValueError("entry mismatch")
    return head


def store(claim=CLAIM, at=AT):
    return ("store", "--id", ID, "--subject", SUBJECT, "--claim", claim,
            "--confidence-permille", "900", "--half-life-days", "10",
            *(("--now-ns", str(at)) if at is not None else ()))


def legacy(name=ID, claim=CLAIM, reason=None):
    """Original fixed-point JSON and digest. Never call the new writer to build v1."""
    pin = sha(f"mem:{name}:{SUBJECT}:{claim}:{AT}".encode())
    return (
        f'{{"memoryId":"{name}","subject":"{SUBJECT}","claim":"{claim}",'
        f'"provenance":"remembered","baseConfidence":0.900000,"halfLifeDays":10.000,'
        f'"createdAtNs":{AT},"invertedAntipattern":{json.dumps(reason is not None)},'
        f'"inversionReason":{json.dumps(reason)},"digest":"{pin}"}}\n'
    ).encode()


class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = InstalledContract()

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="rc-t188-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "advisory"
        self.path = self.root / "agent/memory/operational_memory.jsonl"
        self.calls = []

    def tearDown(self):
        self.package.check()
        print(json.dumps(dict(case=self._testMethodName, programs=self.package.programs,
                              schema=self.package.pin, calls=self.calls), sort_keys=True), flush=True)

    def call(self, *args, file_limit=None):
        start = time.monotonic_ns()
        p = self.package.run("fss", "memory", *args, "--root", self.root, "--json",
                             cwd=self.base, timeout=30, file_limit=file_limit)
        elapsed = time.monotonic_ns() - start
        self.assertFalse(p.stderr)
        self.assertLessEqual(len(p.stdout), 1024 * 1024)
        doc = strict_json(p.stdout)
        if p.returncode:
            self.package.reader.validators["cli_diagnostic.v1.json"].validate(doc)
            self.assertEqual(doc["exit_code"], p.returncode)
            self.assertNotIn(b"private-", p.stdout)
            self.assertNotIn(os.fsencode(self.root), p.stdout)
        self.calls.append(dict(verb=args[0], exit=p.returncode, error=doc.get("error_id"),
                               output=sha(p.stdout), size=len(p.stdout), elapsed_ns=elapsed))
        return p.returncode, doc

    def ok(self, *args):
        status, doc = self.call(*args)
        self.assertEqual(status, 0, doc)
        return doc

    def refuse(self, args, error, code=1):
        before = self.path.read_bytes() if self.path.is_file() else None
        got, doc = self.call(*args)
        self.assertEqual((got, doc.get("error_id")), (code, error))
        self.assertFalse(doc["effect_started"])
        self.assertEqual(self.path.read_bytes() if self.path.is_file() else None, before)
        return doc

    def test_conflict_is_not_a_successful_write(self):
        original = self.ok(*store())
        before = self.path.read_bytes()
        for changed in (store("private-cherry"), store(at=AT + 1),
                        tuple("800" if s == "900" else s for s in store()),
                        tuple("15" if s == "10" else s for s in store())):
            self.refuse(changed, CHANGED, 5)
        repeat = self.ok(*store())
        self.assertEqual(original["journalHead"], repeat["journalHead"])
        self.assertTrue(repeat["alreadyRecorded"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(len(self.ok(*QUERY)["notes"]), 1)
        self.assertEqual(self.ok(*QUERY)["notes"][0]["decayedConfidence"], Decimal("0.450000"))
        self.assertEqual(self.ok(*COMPARE)["rememberedOverrodeObserved"], False)
        inverted = self.ok(*INVERT)
        self.assertNotEqual(inverted["journalHead"], original["journalHead"])
        after = self.path.read_bytes()
        self.assertEqual(replay_head(before), original["journalHead"])
        self.assertEqual(replay_head(after), inverted["journalHead"])
        self.assertTrue(after.startswith(before))
        self.assertEqual(len(after.splitlines()), 2)
        self.assertTrue(self.ok(*INVERT)["alreadyRecorded"])
        self.assertTrue(self.ok(*store())["invertedAntipattern"])
        self.assertEqual(self.ok(*QUERY)["notes"][0]["decayedConfidence"], 0)
        self.assertEqual(self.path.read_bytes(), after)
        self.refuse((*INVERT[:-1], "private-later"), CHANGED, 5)
        for changed in [after.replace(b"private-rule", b"private-move"),
                        after.replace(b"0.900000", b"0.800000"),
                        after.splitlines(keepends=True)[1],
                        after + before]:
            self.assertNotEqual(changed, after)
            self.path.write_bytes(changed)
            self.refuse(QUERY, READ)

    def test_legacy_read_is_exact_and_inversions_preserve_all_prior_bytes(self):
        self.path.parent.mkdir(parents=True)
        old = legacy() * 2
        self.path.write_bytes(old)
        got = self.ok(*QUERY)
        self.assertEqual(got["legacyRows"], 2)
        self.assertEqual(got["journalHead"], replay_head(old))
        self.assertEqual(len(got["notes"]), 1)
        self.assertTrue(self.ok(*store())["alreadyRecorded"])
        self.assertEqual(old, self.path.read_bytes())
        self.ok(*INVERT)
        updated = self.path.read_bytes()
        self.assertEqual(self.ok(*QUERY)["journalHead"], replay_head(updated))
        self.assertTrue(updated.startswith(old))
        self.assertEqual(len(updated.splitlines()), 3)
        self.assertTrue(self.ok(*QUERY)["notes"][0]["invertedAntipattern"])
        self.path.write_bytes(old + legacy(reason="first"))
        self.assertEqual(self.ok(*QUERY)["legacyRows"], 3)
        self.path.write_bytes(updated + legacy("memory:extra"))
        self.refuse(QUERY, READ)

    def test_incomplete_conflicting_and_wrong_kind_refuse_before_projection(self):
        self.path.parent.mkdir(parents=True)
        self.assertEqual(self.ok(*QUERY)["notes"], [])
        self.path.mkdir()
        self.refuse(QUERY, READ)
        self.path.rename(self.base / "directory")
        line = legacy()
        for raw in [b'{"memoryId":"memory:oak","claim":"private-wrong"}\n',
                    line.rstrip(), line[:-13], line + b"\n",
                    line.replace(b'"remembered"', b'"observed"'),
                    line.replace(b'"memoryId"', b'"extra":true,"memoryId"'),
                    line.replace(b"0.900000", b'"0.900000"'),
                    line.replace(b"10.000", b"0.000"),
                    line.replace(b'"digest"', b'"wrong"'),
                    line.replace(b"private-leaves", b"private-cherry"),
                    legacy(reason="orphan"), line + legacy(claim="private-other"),
                    line + legacy(reason="first") + legacy(reason="second"),
                    line + legacy(reason="first").replace(b"10.000", b"11.000")]:
            self.path.write_bytes(raw)
            self.refuse(QUERY, READ)
        for action in [store(), INVERT, COMPARE]:
            self.refuse(action, READ)
        self.assertEqual(set(self.root.iterdir()), {self.root / "agent"})

    def test_no_partial_answers_on_overflow_or_clock_disagreement(self):
        self.path.parent.mkdir(parents=True)
        old = b"".join(legacy(f"memory:{n}") for n in range(256))
        self.path.write_bytes(old)
        self.assertEqual(len(self.ok(*QUERY)["notes"]), 256)
        self.path.write_bytes(old + legacy())
        self.refuse(QUERY, "ERR-MEMORY-BUDGET-EXCEEDED-001", 5)
        self.refuse(COMPARE, "ERR-MEMORY-BUDGET-EXCEEDED-001", 5)
        self.assertEqual(self.ok(*QUERY, "--subject", "zone:other")["notes"], [])
        self.path.write_bytes(legacy())
        for at in [AT-1, AT + 3650*DAY + 1]:
            outside = self.ok("query", "--now-ns", str(at))
            self.assertEqual(outside["notes"], [])
            self.assertEqual(outside["outsideValidity"], 1)
            self.assertFalse(outside["absenceCertified"])
        for at in [AT, AT + 3650*DAY]:
            self.assertEqual(len(self.ok("query", "--now-ns", str(at))["notes"]), 1)
        self.path.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
        self.refuse(QUERY, "ERR-MEMORY-BUDGET-EXCEEDED-001", 5)
        self.refuse(store(), "ERR-MEMORY-BUDGET-EXCEEDED-001", 5)

    def test_default_time_uses_the_owner_clock_once(self):
        start = time.time_ns()
        created = self.ok(*store(at=None))
        self.assertLessEqual(start, int(created["createdAtNs"]))
        self.assertLessEqual(int(created["createdAtNs"]), time.time_ns())
        self.assertEqual(created["clockSource"], "host")
        self.assertEqual(created["journalHead"], replay_head(self.path.read_bytes()))
        before = self.path.read_bytes()
        self.assertTrue(self.ok(*store(at=None))["alreadyRecorded"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(len(self.ok("query")["notes"]), 1)

    @unittest.skipUnless(os.name == "posix", "POSIX regular file limit")
    def test_short_append_stops_before_a_second_record(self):
        self.ok(*store())
        before = self.path.read_bytes()
        status, doc = self.call(*INVERT, file_limit=len(before)+8)
        self.assertEqual((status, doc["error_id"]), (1, "ERR-MEMORY-APPEND-001"))
        self.assertTrue(doc["effect_started"])
        self.assertFalse(doc["retryable"])
        self.assertEqual(doc["recovery_class"], "reconciliation_required")
        self.assertEqual(self.path.read_bytes()[:len(before)], before)
        self.assertEqual(len(self.path.read_bytes()), len(before)+8)
        for action in (QUERY, INVERT, store(), COMPARE):
            self.refuse(action, READ)

    @unittest.skipUnless(os.name == "posix", "cooperating local file lock")
    def test_contended_writers_and_retry(self):
        import fcntl
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as worker:
            replies = list(worker.map(lambda _: self.call(*store()), range(12)))
        self.assertTrue(any(code == 0 for code, _ in replies))
        for code, doc in replies:
            if code:
                self.assertEqual(doc["error_id"], BUSY)
        self.ok(*store())
        self.assertEqual(len(self.path.read_bytes().splitlines()), 1)
        with self.path.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for action in (QUERY, INVERT, store(), COMPARE):
                self.refuse(action, BUSY, 5)
        self.ok(*INVERT)
        self.assertEqual(len(self.path.read_bytes().splitlines()), 2)
