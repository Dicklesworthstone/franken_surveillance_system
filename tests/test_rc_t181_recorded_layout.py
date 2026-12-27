"""RC-T181. Installed recorded-file storage boundary. Set FSS_BIN to the package's fss."""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
WATCH = REPO / "website/public/watch"
SITE = "site:juniper-house"
MOVIES = (
    ("after-hours", "after-hours.mp4", "porch", 100),
    ("delivery-dropout", "dropout.mkv", "porch", 200),
    ("wildlife", "wildlife.mp4", "garden", 300),
)
REFUSAL = "ERR-INGEST-RECORDED-LAYOUT-001"
from scripts.verify_agent_reply import Rejected, strict_json
from tests.installed_contract import InstalledContract

sys.path.insert(0, str(REPO / "scripts/e2e"))
try:
    from rc_site import fingerprint
    from rc_standing import mcp_reads
finally:
    sys.path.pop(0)


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class RecordedLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = InstalledContract("fss-file", "fss-event", "fss-mcp")
        cls.reader = cls.package.reader
        cls.bins = cls.package.bins
        cls.programs = cls.package.programs

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="t181-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.observations = []

    def command(self, name, *args, code=0):
        start = time.monotonic_ns()
        p = self.package.run(name, *args, cwd=self.base, timeout=240)
        self.observations.append(dict(tool=name, action=args[0], exit=p.returncode,
            elapsed_ns=time.monotonic_ns()-start, stdout=len(p.stdout), stderr=len(p.stderr),
            answer=digest(p.stdout), diagnostic=digest(p.stderr)))
        self.assertEqual(p.returncode, code, (name, args[0], p.returncode))
        return p

    def report(self, **details):
        self.package.check()
        print(json.dumps(dict(case=self._testMethodName, programs=self.programs, bundle=self.package.pin,
                              steps=self.observations, **details), sort_keys=True), flush=True)

    def options(self, root, index):
        name, file, zone, s = MOVIES[index]
        media = WATCH / ("delivery-dropout" if index == 1 else "night-digest") / file
        return ["--root", root, "--site", SITE, "--input", media, "--sensor", "sensor:" + zone,
                "--stream", "stream:" + name, "--media-format", "mkvavc" if index == 1 else "mp4avc",
                "--receive-time-ns", str((s + 10) * 10**9), "--capture-start-ns", str(s * 10**9),
                "--capture-uncertainty-ns", "1000000", "--assumed-fps", "8"]

    def ingest(self, root, index):
        args = self.options(root, index)
        output = self.command("fss-file", "import", *args)
        fields = dict(line.split("=", 1) for line in output.stdout.decode().splitlines() if "=" in line)
        self.assertEqual(fields["input_sha256"], digest(args[5].read_bytes()))
        return fields

    def check_native_refusal(self, root):
        before = fingerprint(root)
        subject = ["--root", root, "--site", SITE, "--import-id", digest(b"unpublished")]
        for tool, args in (
            ("fss", ["media", "import", *self.options(root, 0), "--json"]),
            ("fss-file", ["import", *self.options(root, 0), "--json"]),
            ("fss-file", ["import", *self.options(root, 0)]),
            # A plain watch is an immutable preview. Only a publication needs the V1 writer.
            ("fss-event", ["watch", *subject, "--interpretation", "ycbcr", "--zone", "porch:0,0,640,360",
                           "--approve", digest(b"not a proposal")]),
        ):
            p = self.command(tool, *args, code=1)
            if "--json" in args:
                self.assertFalse(p.stderr)
                doc = strict_json(p.stdout)
                self.reader.validators["cli_diagnostic.v1.json"].validate(doc)
                self.assertEqual((doc["error_id"], doc["exit_code"]), (REFUSAL, 1))
                self.assertIs(doc["retryable"], False)
                self.assertIs(doc["effect_started"], False)
                self.assertIn("separate", doc["recovery_hint"])
            else:
                self.assertFalse(p.stdout)
                self.assertIn("refusal_id=" + REFUSAL, p.stderr.decode())
            self.assertIn(b"V2", p.stderr + p.stdout)
            self.assertNotIn(b"lost history", p.stderr + p.stdout)
            self.assertNotIn(os.fsencode(root), p.stderr + p.stdout)
            self.assertEqual(fingerprint(root), before)

    def test_fresh_camera_and_incomplete_transfers_are_distinct(self):
        root = self.base / "private camera"
        self.command("fss", "quickstart", "rtsp://127.0.0.1:1/offline", "--root", root, "--site", SITE,
                     "--camera-id", "sensor:commission", "--no-model", "--json")
        self.assertTrue((root / "ledger/epochs").is_dir())
        self.assertFalse((root / "ledger/journal.fssj").exists())
        self.check_native_refusal(root)
        for marker in [".migrate-incomplete", "RESTORE_INCOMPLETE"]:
            (root / marker).write_bytes(b"unfinished")
            before = fingerprint(root)
            p = self.command("fss-file", "import", *self.options(root, 0), code=1)
            self.assertNotIn(REFUSAL.encode(), p.stderr)
            self.assertEqual(fingerprint(root), before)
            (root / marker).rename(self.base / marker)
        self.report(site=fingerprint(root))

    def test_missing_v1_journal_is_real_loss(self):
        root = self.base / "recorded"
        self.ingest(root, 0)
        journal = root / "ledger/journal.fssj"
        journal.rename(self.base / "held")
        before = fingerprint(root)
        p = self.command("fss-file", "import", *self.options(root, 1), code=1)
        self.assertIn(b"lost history", p.stderr)
        self.assertNotIn(REFUSAL.encode(), p.stderr)
        self.assertEqual(fingerprint(root), before)
        self.assertFalse(journal.exists())
        self.report(held=digest((self.base / "held").read_bytes()), site=before)

    def record(self, root):
        inputs = []
        for i, (_, _, zone, _) in enumerate(MOVIES):
            receipt = self.ingest(root, i)
            inputs.append(receipt["input_sha256"])
            subject = ["--root", root, "--site", SITE, "--import-id", receipt["import_identity"]]
            args = ["watch", *subject, "--interpretation", "ycbcr", "--zone", zone + ":0,0,640,360"]
            if i == 1:
                self.command("fss-file", "select-movie", *subject, "--start-movie-tick", "0",
                             "--end-movie-tick", "8000000000")
            else:
                args += ["--pixel-threshold", "12", "--threshold-sigma", "2",
                         "--min-region-pixels", "100", "--confirmation-hits", "2"]
            args += ["--first-segment", "0", "--segment-count", receipt["segment_count"] if i == 1 else "64"]
            preview = json.loads(self.command("fss-event", *args).stdout)
            if i == 1:
                args += ["--retain-coverage", preview["coverage"]["approval_digest"]]
            else:
                args += ["--approve", preview["candidates"][0]["proposal_digest"]]
            outcome = json.loads(self.command("fss-event", *args).stdout)
            self.assertEqual(outcome["published_count"], int(i != 1))
            for key in ("alert_authorized", "effects_authorized", "absence_certifiable"):
                self.assertIs(outcome[key], False)
        return inputs

    def orientations(self, root, phase):
        before = fingerprint(root)
        principal = "principal:local-operator"
        prefix = ["orient", "--root", root, "--principal", principal, "--json"]
        rows = []
        for view, cap in (("pulse", 1536), ("brief", 4096), ("epistemic_map", 4096)):
            wire = self.command("fss", *prefix, "--view", view, "--compact").stdout
            self.assertLessEqual(len(wire) - 1, cap)
            self.assertTrue(wire.endswith(b"\n"))
            quote = self.reader.verify_compact(wire, principal, 4 * 1024 * 1024)
            self.assertEqual(quote["outcome"], "refused")
            raw = self.command("fss", *prefix, "--view", view, "--full").stdout
            page = strict_json(raw)
            self.assertTrue(self.reader.verify(page))
            self.assertEqual(page["inputAnchor"]["capsuleSequence"], 14)
            self.assertEqual(len(page["payload"]["situationFrame"]["coverage"]["gaps"]), 27)
            warnings = page["warnings"]
            self.assertTrue(any("2 published events are single-sensor" in w for w in warnings))
            if phase != "initial":
                expected = "search checkpoint corrupt" if phase == "corrupt" else "search lags"
                self.assertTrue(any(expected in w for w in warnings))
            calls = [(dict(view=view, compact=True), wire, False), (dict(view=view, compact=False), raw, False)]
            if quote["resnapshotRequired"]:
                self.assertNotIn("fullBytes", quote)
                self.assertNotIn(b'"answer":', wire)
            else:
                price = quote["fullBytes"]
                self.assertTrue(self.reader.verify_compact(wire, principal, price, raw)["hydrated"])
                with self.assertRaises(Rejected):
                    self.reader.verify_compact(wire, principal, price - 1)
                for grant in (price, price - 1):
                    short = grant < price
                    args = dict(hydrate_compact=wire[:-1].decode(), max_hydration_bytes=grant)
                    reply = self.command("fss", *prefix, "--hydrate-compact", args["hydrate_compact"],
                                         "--max-hydration-bytes", str(grant), code=5 if short else 0).stdout
                    if short:
                        refused = strict_json(reply)
                        self.assertEqual(refused["errorId"], "ERR-AGENT-CONTEXT-INCOMPLETE-001")
                        self.assertIsNone(refused["payload"])
                    else:
                        self.assertTrue(reply == raw)
                    calls.append((args, reply, short))
            framed = mcp_reads(self.bins, root, [params for params, _, _ in calls], principal)
            for ((_, native, error), (frame, _)) in zip(calls, framed, strict=True):
                self.assertIs(frame["result"]["isError"], error)
                (part,) = frame["result"]["content"]
                self.assertTrue(part["text"].encode() + b"\n" == native)
            rows.append(dict(phase=phase, view=view, compact=quote, warnings=warnings,
                             root=page["inputAnchor"]["authorityRoot"], full=digest(raw[:-1]),
                             cli=[len(n) for _, n, _ in calls], mcp=[n for _, n in framed]))
        self.assertEqual(fingerprint(root), before)
        self.assertEqual(len({r["root"] for r in rows}), 1)
        return rows

    def test_three_movies_migrate_to_a_separate_authority(self):
        root, native = self.base / "recorded", self.base / "native"
        inputs = self.record(root)
        before = fingerprint(root)
        p = self.command("fss", "migrate", "--from", root, "--to", native, "--json")
        receipt = json.loads(p.stdout)
        self.assertTrue(receipt["semantic_equivalence_verified"])
        self.assertEqual(receipt, json.loads((native / "migration_receipt.json").read_bytes()))
        self.assertEqual(fingerprint(root), before)
        after = fingerprint(native)
        self.check_native_refusal(native)
        rows = self.orientations(native, "initial")
        search = native / "state/live_search"
        search.mkdir(parents=True)
        rows += self.orientations(native, "lagging")
        with (search / "search-checkpoint.fssd").open("xb") as f:
            f.write(b"incomplete")
        rows += self.orientations(native, "corrupt")
        self.assertEqual(len({r["root"] for r in rows}), 1)
        self.assertEqual(fingerprint(root), before)
        self.report(inputs=inputs, source=before, migrated=after, migration=receipt["receipt_digest"], views=rows)


if __name__ == "__main__":
    unittest.main()
