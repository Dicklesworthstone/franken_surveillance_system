#!/usr/bin/env python3
"""Unit & adversarial fault tests for `scripts/no_zero_cargo_theater_checker.py` (`RC-T01`)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import no_zero_cargo_theater_checker as checker  # noqa: E402


class TestNoZeroCargoTheater(unittest.TestCase):
    def test_shared_cargo_lane_requires_locked_execution_and_retained_reader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for lane in ("agent", "custody", "lab", "perf", "reference", "security", "threat"):
                src = SCRIPTS / f"ql_{lane}_lane.py"
                self.assertEqual(checker.audit_script(src), [])
                text = src.read_text(encoding="utf-8")
                target = Path(td) / src.name
                for removed in ("import rust_qual_exec", "run_lane_cargo", "verify_lane_cargo",
                                "--offline", "--locked"):
                    with self.subTest(lane=lane, removed=removed):
                        target.write_text(text.replace(removed, "" if removed.startswith("import") else "missing"), encoding="utf-8")
                        self.assertTrue(checker.audit_script(target))

    def test_malformed_and_dynamic_invocations_keep_their_previous_disposition(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            script = Path(td) / "other.py"
            script.write_text("if :\n", encoding="utf-8")
            self.assertIn("unparseable script", checker.audit_script(script)[0])
            launch = 'subprocess.run(argv)\nreceipt = {"status": "passed"}\n'
            script.write_text(launch, encoding="utf-8")
            self.assertTrue(checker.audit_script(script))
            script.write_text('binary = "cargo"\n' + launch, encoding="utf-8")
            self.assertEqual(checker.audit_script(script), [])

    def test_showcase_must_launch_the_catalog_probe(self) -> None:
        consumer = SCRIPTS / "verify_website_showcase.py"
        self.assertEqual(checker.audit_script(consumer), [])
        source = consumer.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="fss-theater-catalog-") as td:
            removed = Path(td) / consumer.name
            removed.write_text(source.replace("subprocess.run(", "read_fixture("), encoding="utf-8")
            self.assertTrue(checker.audit_script(removed))


    def test_synthetic_python_receipt_without_cargo_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss-theater-neg-") as td:
            d = Path(td)
            fake = d / "fake_wp999_qualification.py"
            fake.write_text(
                'import json\n'
                'def emit_receipt(out):\n'
                '    doc = {"schema": "fake.v1", "status": "passed", "note": "cargo mentioned in prose only"}\n'
                '    out.write_text(json.dumps(doc))\n',
                encoding="utf-8",
            )
            report = checker.audit_directory(d)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["violationCount"], 1)
            self.assertIn("fake_wp999_qualification.py", report["violations"][0])

            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "no_zero_cargo_theater_checker.py"), "--scripts-dir", str(d)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0, "checker must exit non-zero on theater script")

    def test_real_cargo_or_formal_verifier_script_passes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss-theater-pos-") as td:
            d = Path(td)
            real = d / "real_rust_qualification.py"
            real.write_text(
                'import json, subprocess\n'
                'def run_qual():\n'
                '    res = subprocess.run(["cargo", "test", "--locked", "--offline"], check=True)\n'
                '    return {"receipt": True, "status": "passed", "rc": res.returncode}\n',
                encoding="utf-8",
            )
            formal = d / "real_lean_qualification.py"
            formal.write_text(
                'import subprocess\n'
                'def run_formal():\n'
                '    subprocess.run(["lake", "build"], check=True)\n'
                '    return {"verdict": "passed"}\n',
                encoding="utf-8",
            )
            report = checker.audit_directory(d)
            self.assertEqual(report["status"], "passed", report["violations"])
            self.assertEqual(report["violationCount"], 0)


if __name__ == "__main__":
    unittest.main()
