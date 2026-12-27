"""RC-T191. Import three retained frames against a real, already populated site."""
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from scripts.verify_agent_reply import strict_json
from tests.installed_contract import InstalledContract

MEDIA = Path(__file__).resolve().parent / "fixtures/media/mjpeg/mjpeg_clean_3frames.mjpeg"
MOVIE = Path(__file__).resolve().parents[1] / "crates/fss-container/tests/fixtures/interleaved_av.mp4"
MAX_NS = 2**127 - 1
SECOND = 1_000_000_000
AFTER = "ERR-INGEST-CAPTURE-HINT-AFTER-RECEIVE-001"
INVALID = "ERR-INGEST-CAPTURE-HINT-INVALID-001"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def snapshot(root):
    return {p.relative_to(root).as_posix(): digest(p.read_bytes())
            for p in sorted(root.rglob("*")) if p.is_file()}


class CaptureIntervals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = InstalledContract("fss-file")

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="t191-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "recorded"
        self.calls = []
        self.media = digest(MEDIA.read_bytes())
        self.assertEqual(self.media,
                         "sha256:5d0ad1de84dd83b354310d873ec1f1f8d02557b33b4420f3838673679d7591e7")
        self.initial = self.accept("original", 6 * SECOND + 10, 5 * SECOND, 10)
        self.before = snapshot(self.root)
        self.assertIn("ledger/journal.fssj", self.before)
        self.assertTrue(any("objects" in key for key in self.before))

    def tearDown(self):
        self.package.check()
        self.assertEqual(self.media, digest(MEDIA.read_bytes()))
        print(json.dumps(dict(case=self._testMethodName, programs=self.package.programs,
                              bundle=self.package.pin, media=self.media, calls=self.calls),
                         sort_keys=True), flush=True)

    def run_import(self, sensor, receive, start, uncertainty, fps="2", source=MEDIA):
        started = time.monotonic_ns()
        proc = self.package.run(
            "fss-file", "import", "--root", self.root, "--site", "site:bounds",
            "--input", source, "--sensor", "sensor:" + sensor, "--stream", "stream:one",
            "--receive-time-ns", str(receive), "--media-format", "mjpeg" if source == MEDIA else "mp4avc",
            "--capture-start-ns", str(start), "--capture-uncertainty-ns", str(uncertainty),
            "--assumed-fps", fps, "--json", cwd=self.work, timeout=30,
        )
        elapsed = time.monotonic_ns() - started
        state = snapshot(self.root)
        self.calls.append(dict(media=digest(source.read_bytes()), sensor=sensor, receive=str(receive), start=str(start),
                               uncertainty=uncertainty, fps=fps, elapsed_ns=elapsed,
                               exit=proc.returncode, stdout=digest(proc.stdout),
                               stderr=digest(proc.stderr), file_count=len(state),
                               state=digest(json.dumps(state, sort_keys=True).encode())))
        return proc, state

    def accept(self, sensor, receive, start, uncertainty, operation="new"):
        proc, _ = self.run_import(sensor, receive, start, uncertainty)
        self.assertEqual((proc.returncode, proc.stderr), (0, b""))
        reply = strict_json(proc.stdout)
        self.assertEqual(reply["operation"], operation)
        self.assertEqual(reply["verified_source_sha256"], self.media)
        self.assertEqual(reply["segment_count"], 3)
        self.assertEqual(reply["capture_time_class"], "operator_assumption")
        self.assertIs(reply["absence_certifiable"], False)
        return reply

    def readback(self, receipt, verb, *args):
        before = snapshot(self.root)
        started = time.monotonic_ns()
        proc = self.package.run(
            "fss-file", verb, "--root", self.root, "--site", "site:bounds",
            "--import-id", receipt["import_identity"], *args, "--json",
            cwd=self.work, timeout=30,
        )
        self.calls.append(dict(verb=verb, elapsed_ns=time.monotonic_ns() - started,
                               exit=proc.returncode, stdout=digest(proc.stdout)))
        self.assertEqual((proc.returncode, proc.stderr), (0, b""))
        self.assertEqual(snapshot(self.root), before)
        reply = strict_json(proc.stdout)
        for key in ("import_identity", "manifest_digest", "import_root", "input_sha256",
                    "capture_time_class", "segment_count", "absence_certifiable"):
            self.assertEqual(reply[key], receipt[key])
        self.assertIs(reply["deployment_mutated"], False)
        if verb == "verify":
            self.assertEqual(reply["verified_source_sha256"], receipt["input_sha256"])
        return reply

    def confirm_retry(self):
        retry = self.accept("original", 6 * SECOND + 10, 5 * SECOND, 10, "idempotent_existing")
        self.assertEqual(retry, {**self.initial, "operation": "idempotent_existing"})
        self.assertEqual(snapshot(self.root), self.before)
        self.readback(retry, "verify")
        # Original JPEG boundaries in the independent three-frame fixture.
        raw = MEDIA.read_bytes()
        for i, (a, b) in enumerate(((0, 907), (907, 1849), (1849, len(raw)))):
            dest = self.work / f"segment-{i}.jpg"
            reply = self.readback(retry, "extract", "--segment", str(i), "--output", dest)
            self.assertEqual(reply["extracted_sha256"], digest(raw[a:b]))
            self.assertEqual(dest.read_bytes(), raw[a:b])

    def refuse(self, receive, start, width, fps, identity, detail, source=MEDIA):
        # A different sensor would get a new slot if the import were to proceed.
        proc, state = self.run_import("candidate", receive, start, width, fps, source)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, b"")
        err = proc.stderr.decode()
        self.assertEqual(err.count("refusal_id="), 1)
        self.assertIn("refusal_id=" + identity, err.splitlines())
        self.assertIn(detail, err)
        self.assertEqual(state, self.before)
        self.calls[-1]["refusal"] = identity

    def test_first_offending_frame_and_exact_latest(self):
        start = 5 * SECOND
        for index in range(3):
            for width in (0, 10):
                latest = start + index * (SECOND // 2) + width
                if latest == start:
                    continue
                with self.subTest(index=index, width=width):
                    self.refuse(latest - 1, start, width, "2", AFTER,
                                f"segment {index} capture latest TimestampNs({latest}) "
                                f"after receive time TimestampNs({latest - 1})")
        # A genuinely future start is refused during argument checking.
        proc, state = self.run_import("candidate", start - 1, start, 0)
        self.assertEqual((proc.returncode, proc.stdout), (2, b""))
        self.assertTrue(proc.stderr.startswith(b"ERR-CLI-MALFORMED-VALUE-001:"))
        self.assertEqual(state, self.before)
        self.confirm_retry()

    def test_overflow_never_publishes_saturated_intervals(self):
        for start, width, fps, index in (
                (MAX_NS, 1, "2", 0),
                (MAX_NS - SECOND + 1, 0, "2", 2),
                (MAX_NS - SECOND, 1, "2", 2),
                (0, 0, "1e-200", 1),
                (0, 0, "1e-310", 1),
        ):
            with self.subTest(start=start, width=width, fps=fps):
                self.refuse(MAX_NS, start, width, fps, INVALID, f"segment {index}")
        self.confirm_retry()

    def test_presentation_time_controls_container_import(self):
        # In this retained testsrc2 fixture, the first two video presentation
        # ticks are 4096 and 10240 and the maximum is 22528, at 10240 ticks/s.
        pin = "sha256:21815d58d34cef6550de7934f184d46953603e3d15dc61d11bfe0be8496a6231"
        self.assertEqual(digest(MOVIE.read_bytes()), pin)
        width = 7
        start = MAX_NS - (22528 - 4096) * SECOND // 10240 - width
        second = start + (10240 - 4096) * SECOND // 10240 + width
        # This rate cannot describe even the second offset of a raw stream.
        fps = "1e-200"
        for receive, latest, index in ((second - 1, second, 1), (MAX_NS - 1, MAX_NS, 9)):
            self.refuse(receive, start, width, fps, AFTER,
                        f"segment {index} capture latest TimestampNs({latest}) "
                        f"after receive time TimestampNs({receive})", MOVIE)
        self.refuse(MAX_NS, start + 1, width, fps, INVALID, "segment 9", MOVIE)
        proc, _ = self.run_import("candidate", MAX_NS, start, width, fps, MOVIE)
        self.assertEqual((proc.returncode, proc.stderr), (0, b""))
        reply = strict_json(proc.stdout)
        self.assertEqual(reply["operation"], "new")
        self.assertEqual(reply["verified_source_sha256"], pin)
        self.assertEqual(reply["segment_count"], 10)
        self.assertEqual(reply["capture_time_class"], "operator_assumption")
        self.assertIs(reply["absence_certifiable"], False)
        self.readback(reply, "verify")

    def test_exact_largest_latest_and_largest_uncertainty(self):
        for label, width in [("upper", 0), ("symmetric", 2**64 - 1)]:
            start = MAX_NS - SECOND - width
            doc = self.accept(label, MAX_NS, start, width)
            self.assertNotEqual(doc["import_root"], self.initial["import_root"])
            state = snapshot(self.root)
            retry = self.accept(label, MAX_NS, start, width, "idempotent_existing")
            self.assertEqual(retry, {**doc, "operation": "idempotent_existing"})
            self.assertEqual(snapshot(self.root), state)
            self.readback(retry, "verify")


if __name__ == "__main__":
    unittest.main()
