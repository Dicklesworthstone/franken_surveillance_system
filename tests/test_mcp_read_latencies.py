"""Boundary and mutation controls for the four-reader study.

For the transcript controls set FSS_MCP_READ_TRIAL to one complete
trial directory. All mutations are in memory. No fixture text is printed.
"""
import json
import os
import unittest
from copy import deepcopy
from pathlib import Path

from scripts import check_mcp_read_latencies as reader


class Estimator(unittest.TestCase):
    def test_exact_limits_fail_in_microseconds(self):
        for size, limit in [(96, 15_000), (20, 10_000)]:
            for delta in (-1, 0, 1):
                times = [limit * 2, limit + delta] + [1] * (size - 2)
                observed = reader.stats(times)
                self.assertEqual(observed["p99Us"], limit + delta)
                self.assertEqual(observed["p99Us"] < limit, delta < 0)
                self.assertEqual(observed["maxUs"], limit * 2)
        self.assertEqual(reader.stats([9_000] * 960 + [19_000] * 12)["p99Us"], 19_000)

    def test_exact_shape(self):
        rows = list(reader.workload())
        self.assertEqual(len(dict(rows)), 128)
        self.assertEqual(sum(map(len, reader.corpus().values())), 237)
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            with self.assertRaises(reader.Incomplete):
                reader.parse(token)
        for agent in range(4):
            calls = [(rpc, op) for (phase, i, rpc), op in rows if phase == "concurrent" and i == agent]
            self.assertEqual([i for i, kind in calls if kind == "h3"], [7, 20])
            self.assertEqual([i for i, _ in calls], list(range(3, 29)))
        for samples in ([], [-1], [False], [1.25]):
            with self.assertRaises(reader.Incomplete):
                reader.stats(samples)


class NativeTranscript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        selected = os.environ.get("FSS_MCP_READ_TRIAL")
        if not selected:
            raise ValueError("Set FSS_MCP_READ_TRIAL to a complete trial directory from rc_t107_collect.py")
        root = Path(selected)
        cls.original, cls.groups = reader.trial(root)
        cls.log = (root / "output.log").read_text()
        [step] = (root / "reports/test-logs/mcp-14-ops").glob("run-*/step-5")
        cls.wire = (step / "mcp_14_ops_transcript.jsonl").read_bytes()
        cls.report = reader.parse((step / "mcp_14_ops_e2e_report.json").read_bytes())
        cls.calls, _ = reader.read_samples(cls.log)

    def test_rpc_and_integrity(self):
        records = list(self.calls.values())

        def check(rows):
            text = "\n".join("MCP_READ_SAMPLE " + json.dumps(obj) for obj in rows)
            samples, _ = reader.read_samples(text)
            reader.check_transcript(self.report, self.wire, samples)

        check(records)
        for partial in (records[1:], records + records[:1], [r for r in records if r["op"] != "h3"],
                        [r for r in records if r["agent"] != 2]):
            with self.assertRaises(reader.Incomplete):
                check(partial)
        idx = next(i for i, row in enumerate(records) if row["op"] == "events")
        for key, altered in (("payload", reader.sha(b"other")), ("anchor", reader.sha(b"different")),
                             ("decision", None), ("args", reader.sha(b"selector")), ("agent", 9),
                             ("response", reader.sha(b"wrong wire")),
                             ("error", True), ("cancelled", True), ("us", 999_999), ("responseBytes", 1)):
            with self.subTest(key=key), self.assertRaises(reader.Incomplete):
                check(records[:idx] + [dict(records[idx], **{key: altered})] + records[idx + 1:])
        with self.assertRaises(reader.Incomplete):
            reader.check_transcript(self.report, self.wire[:-1], self.calls)

    def test_resealed_untimed_calls_and_private_previews(self):
        records = [reader.parse(raw) for raw in self.wire.splitlines()]
        for client, rpc, altered in (
            ("s3-agent-3", 1, dict(client="s3-agent-2")),
            ("s1-ops-agent", 78, dict(rpcId=77)),
            ("s2-cap-only", 2, dict(tool="plan")),
            ("s2-admin", 16, dict(isError=False)),
            ("s3-agent-1", 7, dict(responsePreview="short body")),
            ("s3-agent-2", 6, dict(since="anchor:" + "a" * 16 + ":7:e0:" + "0" * 64)),
            ("s3-agent-0", 5, dict(requestDigest=reader.sha(b"substitute"))),
        ):
            changed = deepcopy(records)
            row = next(r for r in changed if r["client"] == client and r["rpcId"] == rpc)
            row.update(altered)
            wire = b"".join(reader.encode(r) + b"\n" for r in changed)
            report = dict(self.report, transcriptDigest=reader.sha(wire), transcriptBytes=len(wire))
            with self.subTest(client=client, rpc=rpc), self.assertRaises(reader.Incomplete):
                reader.check_transcript(report, wire, self.calls)

    def test_reduced_load_or_incomplete_drain(self):
        for original, change in (("tick_ms=12", "tick_ms=24"), ("sensors=8", "sensors=4"),
                                 ("active=0", "active=2"), ("leaked=0", "leaked=1"),
                                 ("ring_cap=4194304", "ring_cap=8388608"), ("rpcs=104", "rpcs=98"),
                                 ("reads=96", "reads=92"), ("h3=8", "h3=0"),
                                 (reader.FIXTURE, reader.sha(b"foreign"))):
            altered = self.log.replace(original, change)
            with self.subTest(change=change), self.assertRaises(reader.Incomplete):
                reader.metrics(altered, self.original["latency"])

    def test_disagreeing_case_records(self):
        source = self.original

        def cases(report, code):
            reader.check_cases(report, code, source["latency"], source["measurements"])

        with self.assertRaises(reader.Incomplete):
            cases(self.report, 101 - source["exit"])
        for path, changed in (
            (["caseOutcomes", "deniedReader"], "MISSING"),
            (["caseOutcomes", "heldCapacity"], "FAIL"),
            (["scenario2Adversarial", "redactedPixelProof", "maskedSentinelLeaks"], 1),
            (["scenario1Lifecycle", "daemonActiveTasksAfterStop"], 1),
            (["scenario3Concurrency", "orientQueryLatency", "count"], 95),
            (["scenario3Concurrency", "daemonVerifiedBatches"], 0),
        ):
            copy = deepcopy(self.report)
            node = copy
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = changed
            with self.subTest(path=path), self.assertRaises(reader.Incomplete):
                cases(copy, source["exit"])


if __name__ == "__main__":
    unittest.main()
