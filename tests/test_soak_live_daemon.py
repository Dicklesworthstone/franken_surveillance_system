#!/usr/bin/env python3
"""Soak measurement and local pipe faults. Does not contact a sensor."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import soak_live_daemon as soak  # noqa: E402


class SoakEvidence(unittest.TestCase):
    def test_missing_incomplete_or_failed_orientation_never_passes(self):
        self.assertIsNone(soak.orient_percentile([], 99))
        for samples, count, errors in [([], 0, 0), ([], 5, 0), ([1.0], 5, 0), ([1.0], 1, 1)]:
            self.assertFalse(soak.orient_within_limit(samples, count, errors, 10))

    def test_p99_keeps_a_slow_observation_and_checks_before_rounding(self):
        values = [0.1] * 4 + [10.0]
        self.assertEqual(soak.percentile(values, 99), 10.0)
        self.assertFalse(soak.orient_within_limit(values, 5, 0, 10))
        self.assertTrue(soak.orient_within_limit([9.9999], 1, 0, 10))

    def test_failed_runs_do_not_reuse_a_green_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "soak_receipt.json"
            path.write_text('{"verdict":"pass"}')
            args = soak.parse_args(["--output-dir", directory, "--bin-dir", directory])
            with self.assertRaises(RuntimeError):
                soak.run_soak(args)
            self.assertEqual(json.loads(path.read_text())["verdict"], "incomplete")
            with self.assertRaises(ValueError):
                soak.publish_records(path, [{"done": False}, {"cost": float("nan")}])
            self.assertEqual(json.loads(path.read_text())["verdict"], "incomplete")

    def test_nonfinite_duration_poll_and_limit_are_rejected_before_launch(self):
        for option in ("--duration-s", "--duration-hours", "--poll-interval-s", "--orient-p99-limit-ms"):
            for value in ("inf", "nan", "0"):
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    soak.run_soak(soak.parse_args([option, value]))

    @unittest.skipUnless(os.name == "posix", "the daemon uses Unix domain sockets")
    def test_pipe_rejects_stalls_short_reads_and_mismatched_replies(self):
        def read(payload, *, stall=False):
            reader, writer = os.pipe()
            with os.fdopen(reader, "rb"), os.fdopen(writer, "wb") as sender:
                sender.write(payload)
                sender.flush()
                if not stall:
                    sender.close()
                return soak.McpOrientClient.read_reply(reader, 7, 0.1)

        valid = b'{"jsonrpc":"2.0","id":7,"result":{}}\n'
        self.assertEqual(read(valid)["id"], 7)
        with self.assertRaises(TimeoutError):
            read(valid[:-1], stall=True)
        with self.assertRaises(RuntimeError):
            read(valid[:-1])
        for invalid in [valid.replace(b"7", b"6"), valid.replace(b"7", b"true"),
                        valid.replace(b'"result"', b'"error":{},"result"'), valid + valid]:
            with self.assertRaises(ValueError):
                read(invalid)


if __name__ == "__main__":
    unittest.main()
