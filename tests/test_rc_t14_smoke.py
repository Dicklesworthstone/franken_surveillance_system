"""Field credit is never an output of the synthetic evaluator."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts.e2e import rc_t14_smoke as smoke


class SmokeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = "20261215T000001Z-1234"
        self.inputs = {"labels": "a", "candidates": "b", "executable": "c"}
        self.rows = [
            dict(ts_ms=12, run_id=self.run, bead_id="RC-T14", test_name=name,
                 step_id=step, correlation_id=f"corr-{name}-{step}", plane="cognition",
                 seed=14, latency_ms=1, obligations_open=0, input_digest=smoke.digest(b"in"),
                 output_digest=smoke.digest(b"out"), outcome="pass", error_code="", detail="ok")
            for name, step in smoke.STEPS.items()
        ]
        self.rows[-1].update(inputs=self.inputs, input_digest=smoke.commit(self.inputs))

    def validate(self, rows):
        smoke.validate(rows, self.run, self.inputs, b"out")

    def test_exact_membership_and_run(self):
        self.validate(self.rows)
        # Two Rust tests in one Cargo stage may finish in either order.
        self.validate([self.rows[1], self.rows[0], *self.rows[2:]])
        for rows in (self.rows[:6], self.rows[1:], self.rows * 2, [self.rows[0]] * 7):
            with self.assertRaises(ValueError):
                self.validate(rows)
        for key, value in [("test_name", "other"), ("run_id", "previous"),
                           ("step_id", self.rows[1]["step_id"]), ("outcome", "skip"),
                           ("error_code", "timeout"), ("obligations_open", 1),
                           ("input_digest", "sha256:bad"), ("seed", True)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.validate([dict(self.rows[0], **{key: value}), *self.rows[1:]])

    def test_score_binding(self):
        for field in self.inputs:
            rows = copy.deepcopy(self.rows)
            rows[-1]["inputs"][field] += "x"
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.validate(rows)
        with self.assertRaises(ValueError):
            smoke.validate(self.rows, self.run, self.inputs, b"unrelated report")

    def test_fixture_contents_and_evaluator_change_commitment(self):
        binary = self.root / "evaluator"
        labels = self.root / "labels.tsv"
        candidates = self.root / "candidates.tsv"
        for path in (binary, labels, candidates):
            path.write_bytes(b"first")
        for path in (binary, labels, candidates):
            before = smoke.commit(smoke.inputs(binary, self.root))
            path.write_bytes(b"second")
            self.assertNotEqual(before, smoke.commit(smoke.inputs(binary, self.root)))

    def test_duplicate_json_keys_and_invalid_calibration(self):
        with self.assertRaises(ValueError):
            smoke.decode('{"outcome":"error","outcome":"pass"}')
        with self.assertRaises(ValueError):
            smoke.check_report(json.dumps({"score_calibration": {}, "split_conformal": {}}).encode())
