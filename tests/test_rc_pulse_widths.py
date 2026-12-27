"""RC-T73 report decoder controls. Synthetic values exercise the decoder only."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/e2e"))
try:
    import rc_pulse_report as report
finally:
    sys.path.pop(0)


class WidthReport(unittest.TestCase):
    def setUp(self):
        self.proof = report.digest(b"terminal")
        self.programs = {k: report.digest(k.encode())[7:] for k in ("fss", "fss-daemon", "fss-mcp")}
        self.root = dict(state_root=report.digest(b"camera"), sequence=12)
        self.site = dict(restarted=self.root, binaries=self.programs, accepted_receipt=report.digest(b"pending"))
        self.floors = {phase + "_loaded": dict(tokens=250, reference_bytes=999, bytes=20, files=2)
                       for phase in ("pending", "verified")}
        self.lines = []
        tools = report.digest("".join(self.programs.values()).encode())
        for phase, proof in zip(report.PHASES, (self.site["accepted_receipt"], self.proof, "-"), strict=True):
            verified = phase == "verified"
            root = report.digest(b"other") if phase == "disconnected" else self.root["state_root"]
            raw = []
            for width in report.WIDTHS:
                nonce = (phase + str(width)).encode()
                costs = [1450, 4096, 250, 999, 20, 2, 123456, 2048, 1451, 1612, 4097, 4810, 4097, 4810]
                row = dict(phase=phase, width=width, seq=12, root=root, journal=report.digest(phase.encode()),
                           receipt=proof, quote=report.digest(b"q" + nonce), answer=report.digest(b"a" + nonce),
                           pack=report.digest(b"p" + nonce), refused=width > 24,
                           metrics=costs + [3600, 4000] * 4 + ([3600, 4000] if verified else [0, 0]))
                raw.append(json.dumps(row))
                self.lines.append("RC_T73_WIDTH " + raw[-1])
            stamp = report.digest(("\n".join(raw) + "\n").encode())
            self.lines.append(f"RC_T73_ROWS {phase} {tools} {report.digest(b'bundle')} 250 999 20 2 {stamp}")

    def read(self, lines):
        return report.widths(lines, self.site, self.floors, self.proof)

    def test_complete_and_independently_bound(self):
        summary = self.read(self.lines)
        for phase in summary["phases"].values():
            self.assertEqual((phase["rows"], phase["successful"], phase["first_refused"]), (118, 14, 25))
        self.floors["verified_loaded"]["bytes"] += 1
        with self.assertRaises(RuntimeError):
            self.read(self.lines)

    def test_skipped_swapped_duplicated_or_unbound(self):
        for bad in (self.lines[1:], self.lines[:-1], self.lines[:2][::-1] + self.lines[2:],
                    self.lines + self.lines[:1], [self.lines[0]] + self.lines,
                    [self.lines[0].replace("123456", "123457")] + self.lines[1:],
                    [self.lines[0].replace('"width": 11', '"width": 11, "width": 11')] + self.lines[1:]):
            with self.assertRaises((ValueError, RuntimeError)):
                self.read(bad)

    def test_wrong_charge_even_when_rehashed(self):
        # A valid row checksum does not make a changed budget, obligation,
        # terminal receipt or missing transport measurement valid.
        for old, new in (("1451", "1452"), ("1450", "1537"), ("250, 999", "251, 999"),
                         ("250, 999", "250, 997"), ("3600, 4000", "3600, 0"),
                         (self.site["accepted_receipt"], self.proof), ("false", "0")):
            bad = self.lines.copy()
            bad[0] = bad[0].replace(old, new)
            self.assertNotEqual(bad[0], self.lines[0])
            body = "".join(r.removeprefix("RC_T73_WIDTH ") + "\n" for r in bad[:118])
            bad[118] = bad[118].rsplit(" ", 1)[0] + " " + report.digest(body.encode())
            with self.subTest(field=old), self.assertRaises(RuntimeError):
                self.read(bad)


if __name__ == "__main__":
    unittest.main()
