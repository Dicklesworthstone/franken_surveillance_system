#!/usr/bin/env python3
"""Unit, differential, fault, and adversarial tests for FSS-118 (fss-x4a.12.17)."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER = REPO_ROOT / "scripts" / "lab_media_differential_runner.py"


def run_cli(*args: str, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [sys.executable, str(RUNNER), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
    )


class TestFss118LabMediaDifferentialRunner(unittest.TestCase):
    def test_01_live_smoke_all_three_codecs_deterministic_and_bundle_verified(self) -> None:
        if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
            self.skipTest("ffmpeg/ffprobe not installed")
        with tempfile.TemporaryDirectory(prefix="fss118_smoke_") as tmp:
            b1 = Path(tmp) / "bundle1"
            b2 = Path(tmp) / "bundle2"
            r1 = run_cli(
                "run",
                "--lab-authority", "lab-qual-fss118-smoke",
                "--scope", "smoke",
                "--codecs", "h264,h265,mjpeg",
                "--generation", "7",
                "--bundle-dir", str(b1),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc1 = json.loads(r1.stdout)
            self.assertEqual(doc1["schema"], "fss.lab_media_differential_report.v1")
            self.assertEqual(doc1["verdict"], "pass")
            self.assertEqual(doc1["terminalState"], "completed")
            self.assertEqual(doc1["provenanceClass"], "laboratory_oracle")
            self.assertEqual(doc1["taintMarker"], "lab:tainted:untrusted_comparator")
            self.assertFalse(doc1["mayClaimProductionAuthority"])
            self.assertFalse(doc1["mayClaimSourceEvidence"])
            self.assertFalse(doc1["mayEnterEffectPath"])
            self.assertTrue(doc1["productionAbsence"]["ok"])
            self.assertEqual(doc1["orphanProcesses"], 0)
            counts = doc1["conformanceCounts"]
            self.assertEqual(counts["agreement"], 11)
            self.assertEqual(counts["divergence"], 0)
            self.assertEqual(counts["intentional_unsupported"], 4)
            self.assertEqual(counts["error_only_agreement"], 3)
            self.assertEqual(counts["unexercised"], 0)

            # Verify every admitted comparator digest carries lab:sha256 taint prefix.
            for case in doc1["cases"]:
                self.assertFalse(case["mayClaimProductionAuthority"])
                if case["classification"] == "agreement":
                    self.assertTrue(case["comparatorDigest"].startswith("lab:sha256:"), case)
                    self.assertTrue(case["committedOracleDigest"].startswith("lab:sha256:"), case)
                    self.assertEqual(case["comparatorDigest"], case["committedOracleDigest"])

            # Run a second time and confirm exact deterministic case digests & verdicts.
            r2 = run_cli(
                "run",
                "--lab-authority", "lab-qual-fss118-smoke",
                "--scope", "smoke",
                "--codecs", "h264,h265,mjpeg",
                "--generation", "7",
                "--bundle-dir", str(b2),
            )
            self.assertEqual(r2.returncode, 0, msg=r2.stdout + r2.stderr)
            doc2 = json.loads(r2.stdout)
            self.assertEqual(
                [(c["caseId"], c["classification"], c.get("comparatorDigest")) for c in doc1["cases"]],
                [(c["caseId"], c["classification"], c.get("comparatorDigest")) for c in doc2["cases"]],
            )

            # Standalone offline bundle verification must pass.
            vb = run_cli("verify-bundle", str(b1))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout + vb.stderr)
            vdoc = json.loads(vb.stdout)
            self.assertEqual(vdoc["verdict"], "pass")
            self.assertEqual(vdoc["verifiedFiles"], 5)

            # Surface projection parity across json, cli, mcp, human (both in-process & live CLI).
            sys.path.insert(0, str(REPO_ROOT / "scripts"))
            import lab_media_differential_runner as mod

            cli_txt = mod.format_surface_output(doc1, "cli")
            self.assertIn("verdict=pass", cli_txt)
            self.assertIn("taint=lab:tainted:untrusted_comparator", cli_txt)
            mcp_doc = json.loads(mod.format_surface_output(doc1, "mcp"))
            self.assertEqual(mcp_doc["verdict"], "pass")
            self.assertFalse(mcp_doc["mayClaimProductionAuthority"])
            self.assertEqual(mcp_doc["payload"]["conformanceCounts"], doc1["conformanceCounts"])
            human_txt = mod.format_surface_output(doc1, "human")
            self.assertIn("[PASS]", human_txt)
            rs_mcp = run_cli(
                "run",
                "--lab-authority", "lab-qual-fss118-surface",
                "--codecs", "mjpeg",
                "--custom-stream", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.baseline.jpg",
                "--custom-oracle", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.ffmpeg.luma",
                "--surface", "mcp",
            )
            self.assertEqual(rs_mcp.returncode, 0, msg=rs_mcp.stdout + rs_mcp.stderr)
            self.assertEqual(json.loads(rs_mcp.stdout)["verdict"], "pass")

    def test_02_authority_stale_generation_network_and_path_escape_refusals(self) -> None:
        # 1. Missing/blank authority refused fail-closed without running oracles.
        r_unauth = run_cli("run", "--lab-authority", "   ", "--scope", "smoke")
        self.assertEqual(r_unauth.returncode, 1)
        doc_unauth = json.loads(r_unauth.stdout)
        self.assertEqual(doc_unauth["verdict"], "fail")
        self.assertEqual(doc_unauth["terminalState"], "unauthorized")
        self.assertEqual(doc_unauth["errorCode"], "ERR-LAB-MEDIA-UNAUTHORIZED-001")

        # 2. Pre-run stale generation lease refused.
        r_stale_pre = run_cli(
            "run",
            "--lab-authority", "lab-auth",
            "--generation", "3",
            "--expected-generation", "4",
        )
        self.assertEqual(r_stale_pre.returncode, 1)
        doc_pre = json.loads(r_stale_pre.stdout)
        self.assertEqual(doc_pre["terminalState"], "stale_generation")
        self.assertEqual(doc_pre["errorCode"], "ERR-LAB-MEDIA-STALE-GENERATION-001")

        # 3. Post-run stale generation fence refused.
        if shutil.which("ffmpeg") and shutil.which("ffprobe"):
            r_stale_post = run_cli(
                "run",
                "--lab-authority", "lab-auth",
                "--scope", "smoke",
                "--codecs", "h264",
                "--no-malformed-probes",
                "--max-cases", "1",
                "--generation", "5",
                "--post-generation", "6",
            )
            self.assertEqual(r_stale_post.returncode, 1)
            doc_post = json.loads(r_stale_post.stdout)
            self.assertEqual(doc_post["terminalState"], "stale_generation")
            self.assertEqual(doc_post["errorCode"], "ERR-LAB-MEDIA-STALE-GENERATION-001")

            # 4. Network URI input refused fail-closed.
            r_net = run_cli(
                "run",
                "--lab-authority", "lab-auth",
                "--codecs", "h264",
                "--custom-stream", "rtsp://127.0.0.1:8554/live.sdp",
            )
            self.assertEqual(r_net.returncode, 1)
            self.assertEqual(json.loads(r_net.stdout)["errorCode"], "ERR-LAB-MEDIA-NETWORK-INPUT-REFUSED-001")

            # 5. Path traversal outside allowed fixture roots refused.
            r_esc = run_cli(
                "run",
                "--lab-authority", "lab-auth",
                "--codecs", "h264",
                "--custom-stream", "/etc/hosts",
            )
            self.assertEqual(r_esc.returncode, 1)
            self.assertEqual(json.loads(r_esc.stdout)["errorCode"], "ERR-LAB-MEDIA-PATH-ESCAPE-001")

            # 6. Private/secret path segment refused.
            with tempfile.TemporaryDirectory(prefix="fss118_priv_") as tmp:
                priv_dir = Path(tmp) / "private"
                priv_dir.mkdir()
                fake = priv_dir / "clip.h264"
                fake.write_bytes(b"\x00\x00\x00\x01")
                r_priv = run_cli(
                    "run",
                    "--lab-authority", "lab-auth",
                    "--codecs", "h264",
                    "--extra-fixture-root", str(priv_dir),
                    "--custom-stream", str(fake),
                )
                self.assertEqual(r_priv.returncode, 1)
                self.assertEqual(json.loads(r_priv.stdout)["errorCode"], "ERR-LAB-MEDIA-PRIVATE-MEDIA-REFUSED-001")

    def test_03_honest_oracle_unavailable_and_planted_divergence_with_reproducer(self) -> None:
        # 1. Missing ffmpeg binary reports honest unexercised/oracle_unavailable with exit 2.
        r_missing = run_cli(
            "run",
            "--lab-authority", "lab-auth",
            "--ffmpeg-bin", "/nonexistent/path/ffmpeg-missing",
        )
        self.assertEqual(r_missing.returncode, 2)
        doc_m = json.loads(r_missing.stdout)
        self.assertEqual(doc_m["verdict"], "unexercised")
        self.assertEqual(doc_m["terminalState"], "oracle_unavailable")
        self.assertEqual(doc_m["errorCode"], "ERR-LAB-MEDIA-ORACLE-UNAVAILABLE-001")
        self.assertEqual(doc_m["conformanceCounts"]["unexercised"], 1)

        if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
            return

        # 2. Planted divergence (tampered oracle .sha256) MUST fail closed & emit reproducer.
        with tempfile.TemporaryDirectory(prefix="fss118_div_") as tmp:
            troot = Path(tmp) / "synth"
            troot.mkdir()
            src_stream = REPO_ROOT / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "decode" / "i_qcif_qp28.h264"
            dst_stream = troot / "i_qcif_qp28.h264"
            shutil.copy2(src_stream, dst_stream)
            bad_oracle = troot / "i_qcif_qp28.sha256"
            bad_oracle.write_text(
                "# planted tampered oracle\n"
                "0 38016 0000000000000000000000000000000000000000000000000000000000000000\n"
                "1 38016 9426dd248dca5974527a4a6edc8dcc4c5cbf25ecbf83f94c63186f93d47918e4\n"
                "2 38016 f98c6e9fd868e9d07b90a51e9de233afa541ed9dccc9523d9358af09b439736c\n",
                encoding="utf-8",
            )
            bdir = Path(tmp) / "div_bundle"
            r_div = run_cli(
                "run",
                "--lab-authority", "lab-auth",
                "--codecs", "h264",
                "--extra-fixture-root", str(troot),
                "--custom-stream", str(dst_stream),
                "--custom-oracle", str(bad_oracle),
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(r_div.returncode, 1)
            doc_d = json.loads(r_div.stdout)
            self.assertEqual(doc_d["verdict"], "fail")
            self.assertEqual(doc_d["terminalState"], "divergence_detected")
            self.assertEqual(doc_d["errorCode"], "ERR-LAB-MEDIA-DIVERGENCE-001")
            self.assertEqual(doc_d["conformanceCounts"]["divergence"], 1)
            repros = json.loads((bdir / "reproducers.json").read_text(encoding="utf-8"))
            self.assertEqual(len(repros["reproducers"]), 1)
            self.assertEqual(repros["reproducers"][0]["firstDiff"]["frameIndex"], 0)
            # Bundle containing failure is still verifiable offline.
            vb = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout)
            self.assertEqual(json.loads(vb.stdout)["bundleVerdict"], "fail")

    def test_04_cancellation_budgets_timeout_reap_secret_redaction_and_bundle_tamper(self) -> None:
        if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
            self.skipTest("ffmpeg/ffprobe not installed")

        with tempfile.TemporaryDirectory(prefix="fss118_faults_") as tmp:
            # 1. Cooperative cancellation preserves valid partial cases and never claims pass.
            r_cancel = run_cli(
                "run",
                "--lab-authority", "lab-auth-cancel",
                "--scope", "smoke",
                "--codecs", "h264",
                "--no-malformed-probes",
                "--cancel-after-cases", "2",
            )
            self.assertEqual(r_cancel.returncode, 1)
            dc = json.loads(r_cancel.stdout)
            self.assertEqual(dc["verdict"], "cancelled")
            self.assertEqual(dc["terminalState"], "cancelled")
            self.assertEqual(dc["errorCode"], "ERR-LAB-MEDIA-CANCELLED-001")
            self.assertEqual(dc["casesExecuted"], 2)
            self.assertGreater(dc["conformanceCounts"]["unexercised"], 0)
            self.assertEqual(dc["orphanProcesses"], 0)

            # 2. Tight byte budget stops cleanly and preserves partial work.
            r_bud = run_cli(
                "run",
                "--lab-authority", "lab-auth-budget",
                "--scope", "smoke",
                "--codecs", "h264",
                "--no-malformed-probes",
                "--max-total-input-bytes", "1",
            )
            self.assertEqual(r_bud.returncode, 1)
            db = json.loads(r_bud.stdout)
            self.assertEqual(db["verdict"], "budget_exhausted")
            self.assertEqual(db["errorCode"], "ERR-LAB-MEDIA-BUDGET-EXHAUSTED-001")

            # 3. Hanging subprocess is killed via process group with zero orphans.
            hang_bin = Path(tmp) / "fake_ffprobe_hang.sh"
            hang_bin.write_text(
                "#!/usr/bin/env bash\n"
                "if [ \"$1\" = \"-version\" ]; then echo 'ffprobe fake 0.0'; exit 0; fi\n"
                "sleep 30\n",
                encoding="utf-8",
            )
            hang_bin.chmod(hang_bin.stat().st_mode | stat.S_IXUSR)
            r_to = run_cli(
                "run",
                "--lab-authority", "lab-auth-timeout",
                "--codecs", "h264",
                "--custom-stream", "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.h264",
                "--custom-oracle", "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.sha256",
                "--ffprobe-bin", str(hang_bin),
                "--timeout-sec", "0.5",
            )
            self.assertEqual(r_to.returncode, 1, msg=r_to.stdout + r_to.stderr)
            dt = json.loads(r_to.stdout)
            self.assertEqual(dt["orphanProcesses"], 0)
            self.assertEqual(dt["cases"][0]["errorCode"], "ERR-LAB-MEDIA-TIMEOUT-001")

            # 4. Secret redaction across ALL 6 bundle files (inject secret in authority & stderr).
            secret_tok = "sk_live_SUPERSECRET987654321"
            sec_bundle = Path(tmp) / "redacted_bundle"
            fake_ffprobe_sec = Path(tmp) / "fake_ffprobe_secret.sh"
            fake_ffprobe_sec.write_text(
                "#!/usr/bin/env bash\n"
                "if [ \"$1\" = \"-version\" ]; then echo 'ffprobe fake 0.0'; exit 0; fi\n"
                f"echo 'Authorization: Bearer {secret_tok} password=topsecretpass' >&2\n"
                "exit 1\n",
                encoding="utf-8",
            )
            fake_ffprobe_sec.chmod(fake_ffprobe_sec.stat().st_mode | stat.S_IXUSR)
            run_cli(
                "run",
                "--lab-authority", f"Bearer {secret_tok}",
                "--codecs", "h264",
                "--custom-stream", "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.h264",
                "--custom-oracle", "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.sha256",
                "--ffprobe-bin", str(fake_ffprobe_sec),
                "--bundle-dir", str(sec_bundle),
            )
            for fname in ("report.json", "summary.md", "events.jsonl", "reproducers.json", "oracle_environment.json", "manifest.json"):
                text = (sec_bundle / fname).read_text(encoding="utf-8")
                self.assertNotIn(secret_tok, text, f"secret leaked into {fname}")
                self.assertNotIn("topsecretpass", text, f"password leaked into {fname}")

            # 5. Offline verify-bundle rejects content tampering, path traversal, and symlinks.
            good_bundle = Path(tmp) / "good_bundle"
            rg = run_cli(
                "run",
                "--lab-authority", "lab-auth-tamper",
                "--codecs", "mjpeg",
                "--custom-stream", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.baseline.jpg",
                "--custom-oracle", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.ffmpeg.luma",
                "--bundle-dir", str(good_bundle),
            )
            self.assertEqual(rg.returncode, 0, msg=rg.stdout + rg.stderr)
            self.assertEqual(run_cli("verify-bundle", str(good_bundle)).returncode, 0)

            # Tamper summary.md -> verify-bundle MUST fail.
            (good_bundle / "summary.md").write_text("# tampered\n", encoding="utf-8")
            vt = run_cli("verify-bundle", str(good_bundle))
            self.assertEqual(vt.returncode, 1)
            self.assertIn("digest mismatch", vt.stdout)

            # Path traversal in manifest.json -> verify-bundle MUST fail.
            mpath = good_bundle / "manifest.json"
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["files"][0]["path"] = "../escape.json"
            mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")
            vp = run_cli("verify-bundle", str(good_bundle))
            self.assertEqual(vp.returncode, 1)
            self.assertIn("unsafe or escaping bundle path", vp.stdout)

            # Symlink inside bundle -> verify-bundle MUST fail.
            sym_bundle = Path(tmp) / "sym_bundle"
            run_cli(
                "run",
                "--lab-authority", "lab-auth-sym",
                "--codecs", "mjpeg",
                "--custom-stream", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.baseline.jpg",
                "--custom-oracle", "crates/fss-codec-mjpeg/tests/fixtures/progressive_jpeg/gray_17x19_rst0.ffmpeg.luma",
                "--bundle-dir", str(sym_bundle),
            )
            outside = Path(tmp) / "outside.md"
            outside.write_bytes((sym_bundle / "summary.md").read_bytes())
            (sym_bundle / "summary.md").unlink()
            (sym_bundle / "summary.md").symlink_to(outside)
            vs = run_cli("verify-bundle", str(sym_bundle))
            self.assertEqual(vs.returncode, 1)
            self.assertIn("refused", vs.stdout)


if __name__ == "__main__":
    unittest.main()
