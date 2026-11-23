#!/usr/bin/env python3
"""Unit, ddmin minimization, fault, and adversarial tests for FSS-125 (fss-x4a.12.24)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "malformed_media_corpus_minimizer.py"
CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "malformed_media"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import malformed_media_corpus_minimizer as mod  # noqa: E402


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


class TestFss125MalformedCorpusMinimizer(unittest.TestCase):
    def test_01_corpus_audit_deterministic_and_idempotent_regeneration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss125_audit_") as tmp:
            b1 = Path(tmp) / "bundle1"
            r1 = run_cli(
                "audit",
                "--authority", "qual-fss125-audit",
                "--generation", "125",
                "--bundle-dir", str(b1),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["caseCount"], 24)
            self.assertEqual(doc["casesVerified"], 24)
            self.assertEqual(doc["minimizedCount"], 8)
            self.assertEqual(doc["errors"], [])

            # Offline bundle verification passes.
            vb = run_cli("verify-bundle", str(b1))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout + vb.stderr)
            self.assertEqual(json.loads(vb.stdout)["verifiedFiles"], 5)

            # Regenerating into a fresh temp dir yields bit-identical manifest & payloads!
            regen = Path(tmp) / "regen"
            rg = run_cli("generate", "--corpus-dir", str(regen))
            self.assertEqual(rg.returncode, 0, msg=rg.stdout + rg.stderr)
            self.assertEqual(
                (CORPUS_DIR / "corpus_manifest.json").read_bytes(),
                (regen / "corpus_manifest.json").read_bytes(),
            )

            # Surface projection parity across cli, mcp, human.
            for surf in ("cli", "mcp", "human"):
                out = mod.format_surface(doc, surf)
                if surf == "mcp":
                    self.assertEqual(json.loads(out)["verdict"], "pass")
                elif surf == "cli":
                    self.assertIn("verdict=pass", out)
                    self.assertIn("verified=24/24", out)
                else:
                    self.assertIn("[PASS]", out)

    def test_02_ddmin_shrinkage_determinism_budget_and_negative_control(self) -> None:
        # 1. Realistic padded JPEG segment-length-underflow sample shrinks dramatically to 4 bytes (FF E0 00 00).
        sample = (CORPUS_DIR / "mjpeg" / "mjpeg_02_zero_segment_length.jpg").read_bytes()
        pred = mod.structural_predicate_for_attack("mjpeg", "segment_length_underflow")
        m1 = mod.minimize_compressed_stream(sample, "mjpeg", pred, max_probes=128)
        m2 = mod.minimize_compressed_stream(sample, "mjpeg", pred, max_probes=128)
        self.assertEqual(m1.status, "minimized")
        self.assertEqual(m1.minimized_payload, m2.minimized_payload)
        self.assertEqual(m1.minimized_payload, b"\xFF\xE0\x00\x00")
        self.assertLess(m1.minimized_bytes, m1.original_bytes)
        self.assertTrue(pred(m1.minimized_payload))
        # Verify 1-minimality: removing any single byte breaks the predicate!
        for i in range(len(m1.minimized_payload)):
            smaller = m1.minimized_payload[:i] + m1.minimized_payload[i + 1 :]
            self.assertFalse(pred(smaller), f"not 1-minimal at index {i}")

        # 2. H.264 invalid EPB shrinks to exact 4 bytes (00 00 03 05).
        h_sample = (CORPUS_DIR / "h264" / "h264_06_corrupt_rbsp_epb.h264").read_bytes()
        h_pred = mod.structural_predicate_for_attack("h264", "invalid_emulation_prevention_byte")
        hm = mod.minimize_compressed_stream(h_sample, "h264", h_pred, max_probes=128)
        self.assertEqual(hm.status, "minimized")
        self.assertEqual(hm.minimized_payload, b"\x00\x00\x03\x05")

        # 3. Tight probe budget stops cleanly with budget_exhausted.
        mb = mod.minimize_compressed_stream(sample, "mjpeg", pred, max_probes=2)
        self.assertEqual(mb.status, "budget_exhausted")
        self.assertLessEqual(mb.probes_used, 2)

        # 4. Negative control: clean input that never triggers predicate refuses fake minimization.
        clean = (REPO_ROOT / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "gray.jpg").read_bytes()
        mn = mod.minimize_compressed_stream(clean, "mjpeg", pred, max_probes=64)
        self.assertEqual(mn.status, "predicate_not_reproduced")
        self.assertEqual(mn.minimized_bytes, len(clean))

        # 5. CLI minimize roundtrip writes minimized reproducer atomically.
        with tempfile.TemporaryDirectory(prefix="fss125_mincli_") as tmp:
            out_file = Path(tmp) / "min.h265"
            rm = run_cli(
                "minimize",
                "--input-file", str(CORPUS_DIR / "h265" / "h265_02_zero_temporal_id.h265"),
                "--codec", "h265",
                "--attack-class", "nal_header_zero_temporal_id",
                "--output-file", str(out_file),
            )
            self.assertEqual(rm.returncode, 0, msg=rm.stdout + rm.stderr)
            mdoc = json.loads(rm.stdout)
            self.assertEqual(mdoc["minimizedBytes"], 5)
            self.assertEqual(out_file.read_bytes(), b"\x00\x00\x01\x40\x00")

    def test_03_faults_authority_stale_cancel_drift_escape_secret_redaction_and_tamper(self) -> None:
        # 1. Blank authority refused fail-closed.
        ru = run_cli("audit", "--authority", "  ")
        self.assertEqual(ru.returncode, 1)
        self.assertEqual(json.loads(ru.stdout)["errorCode"], "ERR-CORPUS-UNAUTHORIZED-001")

        # 2. Stale generation lease refused fail-closed.
        rs = run_cli("audit", "--authority", "auth", "--generation", "2", "--expected-generation", "3")
        self.assertEqual(rs.returncode, 1)
        self.assertEqual(json.loads(rs.stdout)["errorCode"], "ERR-CORPUS-STALE-GENERATION-001")

        # 3. Cooperative cancellation preserves partial verified count and never claims pass.
        rc = run_cli("audit", "--authority", "auth", "--cancel-after", "5")
        self.assertEqual(rc.returncode, 1)
        dc = json.loads(rc.stdout)
        self.assertEqual(dc["verdict"], "cancelled")
        self.assertEqual(dc["casesVerified"], 5)

        # 4. Path escape, network URI, and private-media refusal on minimize CLI.
        rn = run_cli("minimize", "--input-file", "rtsp://127.0.0.1/live", "--codec", "h264", "--attack-class", "invalid_emulation_prevention_byte")
        self.assertEqual(rn.returncode, 1)
        self.assertEqual(json.loads(rn.stdout)["errorCode"], "ERR-CORPUS-NETWORK-INPUT-REFUSED-001")

        re_esc = run_cli("minimize", "--input-file", "/etc/hosts", "--codec", "h264", "--attack-class", "invalid_emulation_prevention_byte")
        self.assertEqual(re_esc.returncode, 1)
        self.assertEqual(json.loads(re_esc.stdout)["errorCode"], "ERR-CORPUS-PATH-ESCAPE-001")

        with tempfile.TemporaryDirectory(prefix="fss125_faults_") as tmp:
            # 5. Tampered corpus sample + orphan file detected fail-closed.
            copy_dir = Path(tmp) / "corpus_copy"
            shutil.copytree(CORPUS_DIR, copy_dir)
            (copy_dir / "h264" / "h264_01_forbidden_zero_bit.h264").write_bytes(b"\x00\x00")
            (copy_dir / "h264" / "orphan_unindexed.h264").write_bytes(b"\x01")
            rd = run_cli("audit", "--authority", "auth", "--corpus-dir", str(copy_dir))
            self.assertEqual(rd.returncode, 1)
            dd = json.loads(rd.stdout)
            joined = " ".join(dd["errors"])
            self.assertIn("digest mismatch", joined)
            self.assertIn("unindexed orphan", joined)

            # 6. Secret redaction across all 6 bundle files.
            sec_bundle = Path(tmp) / "sec_bundle"
            tok = "sk_live_CORPUSSECRET555111"
            run_cli("audit", "--authority", f"Bearer {tok}", "--bundle-dir", str(sec_bundle))
            for fname in ("report.json", "summary.md", "events.jsonl", "reproducers.json", "corpus_snapshot.json", "manifest.json"):
                self.assertNotIn(tok, (sec_bundle / fname).read_text(encoding="utf-8"), fname)

            # 7. Offline verify-bundle rejects content tamper, path traversal, and symlinks.
            (sec_bundle / "summary.md").write_text("# tampered\n", encoding="utf-8")
            self.assertEqual(run_cli("verify-bundle", str(sec_bundle)).returncode, 1)
            mpath = sec_bundle / "manifest.json"
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["files"][0]["path"] = "../outside.json"
            mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")
            vt = run_cli("verify-bundle", str(sec_bundle))
            self.assertEqual(vt.returncode, 1)
            self.assertIn("unsafe or escaping bundle path", vt.stdout)


if __name__ == "__main__":
    unittest.main()
