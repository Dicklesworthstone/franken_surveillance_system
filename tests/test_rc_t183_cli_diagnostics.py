"""RC-T183. Validate real refusal channels with the installed offline catalog."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from scripts.verify_agent_reply import strict_json
from tests.installed_contract import InstalledContract

MEDIA = Path(__file__).parent.resolve() / "fixtures/media/mjpeg/mjpeg_clean_3frames.mjpeg"
CONTRACT = "cli_diagnostic.v1.json"
OPERATOR = "operator_action_required"
RECONCILE = "reconciliation_required"
NEVER = "never_unchanged"
RUNTIME = "EXIT-CLI-RUNTIME-FAILURE-001"
INVALID = "EXIT-DOCTOR-NOT-A-DEPLOYMENT-004"


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def state(root):
    """Include empty directories and file modes so a refused mkdir is visible."""
    return {str(p.relative_to(root)): (p.stat().st_mode, pin(p.read_bytes()) if p.is_file() else None)
            for p in sorted(root.rglob("*"))}


class Diagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = InstalledContract("fss-file", "fss-lab")
        cls.validator = cls.package.reader.validators[CONTRACT]

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="t183-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.work = self.base / "empty"
        self.work.mkdir()
        self.site = self.base / "private-root"
        self.out = self.base / "private-output"
        self.observations = []

    def tearDown(self):
        self.package.check()
        print(json.dumps(dict(case=self._testMethodName, programs=self.package.programs,
                              bundle=self.package.pin, media=pin(MEDIA.read_bytes()),
                              steps=self.observations), sort_keys=True), flush=True)

    def invoke(self, *args, code=0, name="fss", writes=False, full=False, file_limit=None):
        before = state(self.base)
        start = time.monotonic_ns()
        if file_limit is not None:
            # Limit this child alone. A regular file can fill during marker
            # creation, while both pipes remain usable for diagnostics.
            child = (
                "import os, resource, signal, sys\n"
                "limit = int(sys.argv[1])\n"
                "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))\n"
                "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
                "os.execv(sys.argv[2], sys.argv[2:])"
            )
            self.package.check()
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c", child, str(file_limit),
                 self.package.bins / name, *args],
                cwd=self.work, timeout=30, env=dict(PATH="", HOME=str(self.work), LC_ALL="C"),
                stdin=subprocess.DEVNULL, capture_output=True,
            )
            self.package.check()
        elif full:
            self.package.check()
            with open("/dev/full", "wb") as sink:
                result = subprocess.run(
                    [self.package.bins / name, *args], cwd=self.work, timeout=30,
                    env=dict(PATH="", HOME=str(self.work), LC_ALL="C"),
                    stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.PIPE,
                )
            self.package.check()
        else:
            result = self.package.run(name, *args, cwd=self.work, timeout=30)
        elapsed = time.monotonic_ns() - start
        after = state(self.base)
        stdout, stderr = result.stdout or b"", result.stderr
        self.observations.append(dict(
            binary=name, action=args[0], elapsed_ns=elapsed, exit=result.returncode,
            input_state=pin(json.dumps(before).encode()), output_state=pin(json.dumps(after).encode()),
            stdout=len(stdout), stderr=len(stderr), out_hash=pin(stdout), err_hash=pin(stderr),
        ))
        self.assertEqual(result.returncode, code)
        self.assertEqual(list(self.work.iterdir()), [])
        if not writes:
            self.assertEqual(before, after)
        return stdout, stderr

    def import_site(self):
        self.invoke("import", "--root", self.site, "--site", "site:private",
                    "--sensor", "sensor:private", "--stream", "stream:case",
                    "--receive-time-ns", "2000000000", "--input", MEDIA,
                    "--media-format", "mjpeg", name="fss-file", writes=True)

    def check(self, raw, command, error, exit_id, code, recovery, *, effect=False, name="fss",
              phase="execution", detail=True):
        doc = strict_json(raw)
        self.observations[-1].update(error=doc.get("error_id"), phase=doc.get("phase"))
        self.validator.validate(doc)
        for key, value in dict(schema="fss.cli_diagnostic.v1", command=command, binary=name,
                               phase=phase, error_id=error, exit_id=exit_id, exit_code=code,
                               contract_basis="fss/1", effect_started=effect, retryable=False,
                               recovery_class=recovery).items():
            self.assertEqual(doc[key], value, key)
        self.assertTrue(doc["proof_handle"].startswith("fss://proof/cli/"))
        self.assertIn(error, doc["correlation_id"])
        if phase != "argument_parsing":
            self.assertIsNone(doc["argument_index"])
        if detail:
            self.assertTrue(doc["detail"])
            self.assertLessEqual(len(doc["detail"].encode()), 512)
        self.assertLess(len(raw), 2048)
        for private in (b"private-", b"site:private", b"sensor:private", os.fsencode(self.base)):
            self.assertNotIn(private, raw)
        return doc

    def refused(self, command, *args, error, code=1, exit_id=RUNTIME, recovery=OPERATOR,
                effect=False, writes=False):
        stdout, stderr = self.invoke(command, *args, "--json", code=code, writes=writes)
        self.assertFalse(stderr)
        self.assertEqual(len(stdout.splitlines()), 1)
        return self.check(stdout, command, error, exit_id, code, recovery, effect=effect)

    def test_broken_and_absent_inputs(self):
        error = "ERR-DOCTOR-NOT-A-DEPLOYMENT-001"
        for command in ("orient", "status"):
            with self.subTest(command=command):
                self.refused(command, "--root", self.site, error=error, code=4, exit_id=INVALID)
        cases = (
            ("search", ("--query", "private-observation"), "ERR-SEARCH-UNREADABLE-001"),
            ("export-evidence", ("--out", self.out), "ERR-EVIDENCE-EXPORT-001"),
        )
        for command, args, identity in cases:
            with self.subTest(command=command):
                doc = self.refused(command, "--root", self.site, *args, error=identity)
                self.assertTrue(doc["recovery_hint"])
        doc = self.refused("migrate", "--from", self.site, "--to", self.out,
                           error="ERR-MIGRATION-NOT-A-DEPLOYMENT-001", code=4, exit_id=INVALID)
        self.assertTrue(doc["recovery_hint"])
        for key in self.validator.schema["required"]:
            damaged = doc.copy()
            del damaged[key]
            self.assertFalse(self.validator.is_valid(damaged), key)
        for edit in (dict(reason="extra"), dict(repair="old"), dict(partial_totals=False),
                     dict(exit_code="4"), dict(effect_started=0), dict(schema="fss.cli_diagnostic.v2")):
            self.assertFalse(self.validator.is_valid({**doc, **edit}))

    def test_site_scope_and_budget(self):
        self.import_site()
        for command in ("doctor", "status"):
            with self.subTest(command=command):
                doc = self.refused(command, "--root", self.site, "--site", "site:private-other",
                                   error="ERR-OP-REQUEST-REFUSED-001", code=5,
                                   exit_id="EXIT-AGENT-REFUSED-005", recovery=NEVER)
                self.assertIn("--site", doc["detail"])
                self.assertEqual(doc["proof_handle"], f"fss://proof/cli/{command}-site-refusal")
                self.invoke(command, "--root", self.site, "--site", "site:private", "--json")
        doc = self.refused("status", "--root", self.site, "--max-journal-bytes", "64",
                           error="ERR-STATUS-OVER-BUDGET-001", code=7,
                           exit_id="EXIT-STATUS-REFUSED-007", recovery=NEVER)
        self.assertIn("budget", doc["detail"])
        self.assertFalse({"anchor", "events", "imports", "sensors", "capsules"} & doc.keys())

    def test_destination_and_publication(self):
        self.import_site()
        self.out.touch()
        doc = self.refused("migrate", "--from", self.site, "--to", self.out,
                           error="ERR-MIGRATION-DESTINATION-EXISTS-001")
        self.assertIn("destination", doc["recovery_hint"])
        doc = self.refused("export-evidence", "--root", self.site, "--out", self.out,
                           error="ERR-EVIDENCE-EXPORT-001", effect=True, recovery=RECONCILE)
        self.assertIn("destination", doc["recovery_hint"])
        interrupted = self.base / "private-partial"
        (interrupted / "merkle_tree.json").mkdir(parents=True)
        source = state(self.site)
        doc = self.refused("export-evidence", "--root", self.site, "--out", interrupted,
                           error="ERR-EVIDENCE-EXPORT-001", effect=True, recovery=RECONCILE,
                           writes=True)
        self.assertIn("partial", doc["recovery_hint"])
        self.assertTrue(any(p.is_file() for p in interrupted.rglob("*")))
        self.assertEqual(state(self.site), source)
        self.invoke("search", "--root", self.site, "--query", "birds", "--json")
        self.invoke("export-evidence", "--root", self.site, "--out", self.base / "fresh",
                    "--json", writes=True)
        self.invoke("migrate", "--from", self.site, "--to", self.base / "native",
                    "--json", writes=True)

    @unittest.skipUnless(os.name == "posix", "requires a per-process file size limit")
    def test_migration_failure_after_creating_the_destination(self):
        self.import_site()
        before = state(self.site)
        for limit, complete in ((4, 0), (512, 1)):
            with self.subTest(file_limit=limit):
                dest = self.base / f"private-destination-{limit}"
                out, err = self.invoke("migrate", "--from", self.site, "--to", dest,
                                       "--json", "--progress-jsonl", file_limit=limit,
                                       writes=True, code=1)
                self.assertEqual(state(self.site), before)
                self.assertTrue(dest.is_dir())
                self.assertFalse((dest / "migration_receipt.json").exists())
                events = [strict_json(line) for line in err.splitlines()]
                self.assertTrue(all(e["schema"] == "fss.migration_progress.v1" for e in events))
                self.assertNotIn(os.fsencode(self.base), err)
                self.assertEqual([e["completed"] for e in events
                                  if e["stage"] == "reserve_destination"], [complete])
                error = "ERR-MIGRATION-VERIFICATION-FAILED-001" if complete else "ERR-MIGRATION-IO-001"
                doc = self.check(out, "migrate", error, RUNTIME, 1, RECONCILE, effect=True)
                self.assertIn("offline", doc["recovery_hint"])

    def test_memory_journal(self):
        store = ("store", "--id", "memory:note", "--subject", "birds", "--claim", "seen")
        invert = ("invert", "--id", "memory:note", "--reason", "moved")
        self.out.touch()
        err = "ERR-MEMORY-APPEND-001"
        self.refused("memory", *store, "--root", self.out, error=err,
                     effect=True, recovery=RECONCILE)
        self.invoke("memory", *store, "--root", self.site, "--json", writes=True)
        journal = self.site / "agent/memory/operational_memory.jsonl"
        if os.name == "posix" and os.geteuid() != 0:
            journal.chmod(0o400)
            try:
                self.refused("memory", *invert, "--root", self.site, error=err,
                             effect=True, recovery=RECONCILE)
            finally:
                journal.chmod(0o600)
        self.invoke("memory", *invert, "--root", self.site, "--json", writes=True)
        journal.write_bytes(b'{"memoryId":"private-note"')
        for args in (("query",), invert, ("reconcile", "--subject", "birds", "--observed", "flew")):
            with self.subTest(verb=args[0]):
                doc = self.refused("memory", *args, "--root", self.site,
                                   error="ERR-MEMORY-READ-001")
                self.assertIn("journal", doc["recovery_hint"])

    def test_separate_stderr_channels(self):
        out, err = self.invoke("status", "--wat", "--json", code=2)
        self.assertFalse(out)
        doc = self.check(err.splitlines()[-1], "status", "ERR-CLI-UNKNOWN-OPTION-001",
                         "EXIT-CLI-UNKNOWN-OPTION-002", 2, NEVER,
                         phase="argument_parsing", detail=False)
        self.assertIsInstance(doc["argument_index"], int)
        self.import_site()
        out, err = self.invoke("recover", "--root", self.site, "--discard-orphaned-staging",
                               "--json", name="fss-lab", code=6)
        self.assertEqual(strict_json(out)["error_id"], "ERR-LAB-RECOVER-NOTHING-TO-DO-001")
        self.assertNotIn(os.fsencode(self.site), err)
        self.check(err.splitlines()[-1], "recover", "ERR-LAB-RECOVER-NOTHING-TO-DO-001",
                   "EXIT-LAB-RECOVER-REFUSED-006", 6, OPERATOR, name="fss-lab", detail=False)

    @unittest.skipUnless(Path("/dev/full").exists(), "requires /dev/full")
    def test_failed_metered_reply_delivery(self):
        args = ("query", "--root", self.site, "--target", "evidence-hydration", "--level", "H0",
                "--principal", "principal:test", "--session", "session:missing", "--generation", "1",
                "--event-id", "event:missing", "--revision-digest", "sha256:" + "1"*64,
                "--anchor", "anchor:" + "2"*16 + ":1:none:" + "3"*64, "--json")
        out, err = self.invoke(*args, full=True, code=5)
        self.assertFalse(out)
        self.check(err, "query", "ERR-CLI-RUNTIME-FAILURE-001", "EXIT-AGENT-REFUSED-005",
                   5, RECONCILE, phase="reply_delivery")
