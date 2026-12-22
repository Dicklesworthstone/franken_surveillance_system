#!/usr/bin/env python3
"""tests/test_offline_release_no_gh.py — Contract, fault, cancel, resume, and
authority suite for FSS-194 (fss-x4a.26.14): complete local qualification and
release execution with GitHub-hosted runners unavailable.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import offline_release_harness as orh  # noqa: E402


def _req(work_dir: Path, **overrides) -> orh.OfflineRehearsalRequest:
    params = dict(
        repo_root=REPO_ROOT,
        work_dir=work_dir,
        release_id="rel:offline-no-gh:v0.2.0",
        version="0.2.0",
        targets=["x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"],
        principal="operator:local-dsr",
        builder="builder:native-linux-01",
        signer="signer:airgapped-hsm-01",
        contract_basis_digest=orh.sha256_bytes(b"contract_basis:fss.test.offline.v1"),
        simulate_capacity_state="sufficient",
    )
    params.update(overrides)
    return orh.OfflineRehearsalRequest(**params)


class TestOfflineReleaseWithoutGitHubRunners(unittest.TestCase):
    def test_full_offline_qualification_interrupted_resume_and_root_last_publish(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss194-full-") as td:
            work = Path(td)
            res = orh.OfflineReleaseRehearsalRunner(_req(work)).run()
            self.assertTrue(res.ok, res.receipt)
            self.assertEqual(res.state, "published_verified")
            self.assertFalse(list(work.rglob("signer.key")))
            signing = res.receipt["details"]["signingAuthority"]
            if signing["minisignAvailable"]:
                self.assertEqual(signing["verifyState"], "verified")
                public = base64.b64encode(bytes.fromhex(signing["verificationKeyHex"])).decode("ascii")
                replay = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "verify",
                     "--manifest", str(work / "release-build-manifest.json"), "--signer", signing["signer"],
                     "--public-key", public, "--signature", str(work / "release-build-manifest.json.minisig")],
                    capture_output=True, text=True, timeout=30, check=True,
                )
                self.assertEqual(json.loads(replay.stdout)["state"], "verified")
            self.assertEqual(res.receipt["githubHostedStatus"], "unavailable_by_construction")
            self.assertFalse(res.receipt["authority"]["hostedCiAuthority"])
            self.assertEqual(res.receipt["details"]["ghUnavailableProbe"]["exitCode"], 127)
            # Interrupted 3-target matrix stopped at 2/3, verified NOT complete, then resumed to 3/3.
            self.assertFalse(res.receipt["details"]["matrixBeforeResume"]["complete"])
            self.assertEqual(res.receipt["details"]["matrixBeforeResume"]["recordedCount"], 2)
            self.assertTrue(res.receipt["details"]["matrixAfterResume"]["complete"])
            self.assertEqual(res.receipt["details"]["sbomCrosscheck"]["status"], "passed")
            self.assertEqual(res.receipt["details"]["independentVerification"]["state"], "verified")
            self.assertTrue(res.receipt_path and res.receipt_path.is_file())
            ver = orh.verify_rehearsal_receipt(res.receipt_path)
            self.assertTrue(ver["ok"], ver)
            self.assertEqual(ver["rehearsalState"], "published_verified")

            # Tampering the persisted receipt MUST be detected fail-closed.
            tampered = json.loads(res.receipt_path.read_text(encoding="utf-8"))
            tampered["version"] = "9.9.9"
            res.receipt_path.write_text(json.dumps(tampered, sort_keys=True), encoding="utf-8")
            bad_ver = orh.verify_rehearsal_receipt(res.receipt_path)
            self.assertFalse(bad_ver["ok"])
            self.assertEqual(bad_ver["state"], "tampered")

    def test_partial_matrix_dirty_snapshot_capacity_and_authority_refusals(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss194-refuse-") as td:
            base = Path(td)

            # 1. Partial target matrix without resume MUST block publication.
            partial = orh.OfflineReleaseRehearsalRunner(
                _req(base / "partial", simulate_matrix_resume=False)
            ).run()
            self.assertFalse(partial.ok)
            self.assertEqual(partial.state, "blocked_partial_matrix")
            self.assertEqual(partial.receipt["errorCode"], "partial_target_matrix_refused")

            # 2. Dirty snapshot MUST fail closed.
            dirty = orh.OfflineReleaseRehearsalRunner(
                _req(base / "dirty", simulate_dirty_snapshot=True)
            ).run()
            self.assertFalse(dirty.ok)
            self.assertEqual(dirty.state, "blocked_dirty_snapshot")
            self.assertEqual(dirty.receipt["errorCode"], "dirty_snapshot_refused")

            # 3. Insufficient host disk capacity MUST block qualification.
            cap_fail = orh.OfflineReleaseRehearsalRunner(
                _req(base / "cap", simulate_capacity_state="insufficient")
            ).run()
            self.assertFalse(cap_fail.ok)
            self.assertEqual(cap_fail.state, "blocked_capacity")
            self.assertEqual(cap_fail.receipt["errorCode"], "capacity_insufficient")

            # 4. Capacity unavailable continues honestly with hostCapacityProven=False.
            cap_unavail = orh.OfflineReleaseRehearsalRunner(
                _req(base / "cap_unavail", simulate_capacity_state="unavailable")
            ).run()
            self.assertTrue(cap_unavail.ok)
            self.assertFalse(cap_unavail.receipt["details"]["hostCapacityProven"])

            # 5. Same builder == signer MUST refuse before any artifact work.
            same_auth = orh.OfflineReleaseRehearsalRunner(
                _req(base / "same_auth", builder="same:id", signer="same:id")
            ).run()
            self.assertFalse(same_auth.ok)
            self.assertEqual(same_auth.state, "blocked_authority")
            self.assertEqual(same_auth.receipt["errorCode"], "same_authority_refused")

            # 6. Floating "latest" version MUST fail closed.
            latest = orh.OfflineReleaseRehearsalRunner(
                _req(base / "latest", version="latest")
            ).run()
            self.assertFalse(latest.ok)
            self.assertEqual(latest.receipt["errorCode"], "latest_alias_forbidden")

    def test_sbom_tamper_download_corruption_indeterminate_and_cancellation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss194-faults-") as td:
            base = Path(td)

            # 1. Tampered SBOM blocks publication before signing/upload.
            sbom_bad = orh.OfflineReleaseRehearsalRunner(
                _req(base / "sbom", simulate_sbom_tamper=True)
            ).run()
            self.assertFalse(sbom_bad.ok)
            self.assertEqual(sbom_bad.state, "blocked_sbom")
            self.assertEqual(sbom_bad.receipt["errorCode"], "sbom_crosscheck_failed")

            # 2. Download-verify corruption blocks root publication (FSS-192).
            dl_corrupt = orh.OfflineReleaseRehearsalRunner(
                _req(base / "dl", simulate_publication_fault="corrupt_download")
            ).run()
            self.assertFalse(dl_corrupt.ok)
            self.assertEqual(dl_corrupt.state, "blocked_publication")
            self.assertEqual(dl_corrupt.receipt["errorCode"], "download_digest_mismatch")

            # 3. Lost ACK after root write surfaces distinct `indeterminate` state.
            indet = orh.OfflineReleaseRehearsalRunner(
                _req(base / "indet", simulate_publication_fault="lost_ack_published")
            ).run()
            self.assertFalse(indet.ok)
            self.assertEqual(indet.state, "indeterminate")
            self.assertEqual(indet.receipt["errorCode"], "root_publish_indeterminate")

            # 4. Cancellation at every stage boundary leaves zero published root.
            for stage in (
                "preflight_policy",
                "sibling_closure",
                "host_capacity",
                "qualification_receipt",
                "target_matrix",
                "sbom_crosscheck",
                "signing_authority",
                "release_publication",
            ):
                cancelled = orh.OfflineReleaseRehearsalRunner(
                    _req(base / f"cancel_{stage}", cancel_at_stage=stage)
                ).run()
                self.assertFalse(cancelled.ok)
                self.assertEqual(cancelled.state, "cancelled")
                self.assertFalse((base / f"cancel_{stage}" / "remote-release-store" / "RELEASE_ROOT.json").exists())

    def test_workflow_nonportability_detection_and_cli_subprocess_offline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss194-cli-") as td:
            base = Path(td)

            # Synthetic repo with non-portable core workflow (`github_hosted_required = true`,
            # hosted `ubuntu-latest`, multiline run, and inline secret ref).
            bad_repo = base / "bad-repo"
            (bad_repo / "architecture").mkdir(parents=True)
            (bad_repo / ".github" / "workflows").mkdir(parents=True)
            (bad_repo / "architecture" / "local_qualification.toml").write_text(
                'authority = "github_actions"\ngithub_hosted_required = true\n',
                encoding="utf-8",
            )
            (bad_repo / ".github" / "workflows" / "release.yml").write_text(
                "jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo inline\n",
                encoding="utf-8",
            )
            bad_check = orh.check_local_qualification_policy(bad_repo)
            self.assertFalse(bad_check["ok"])
            self.assertEqual(bad_check["state"], "blocked_workflow_nonportable")
            self.assertGreaterEqual(len(bad_check["findings"]), 5)
            self.assertTrue(
                any("multiline inline run block" in f for f in bad_check["findings"]),
                bad_check["findings"],
            )

            # Planted non-portable list-item `- run:` steps, shell chaining,
            # path traversal, unpinned cargo, and inline secrets MUST all fail closed.
            planted_repo = base / "planted-repo"
            (planted_repo / "architecture").mkdir(parents=True)
            (planted_repo / ".github" / "workflows").mkdir(parents=True)
            (planted_repo / "architecture" / "local_qualification.toml").write_text(
                (REPO_ROOT / "architecture" / "local_qualification.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (planted_repo / ".github" / "workflows" / "ci.yml").write_text(
                "jobs:\n"
                "  qualify:\n"
                "    runs-on: self-hosted\n"
                "    steps:\n"
                "      - run: echo inline bypass\n"
                "      - run: bash scripts/qualify.sh && curl https://example.invalid\n"
                "      - run: bash scripts/qualify.sh & curl https://example.invalid\n"
                "      - run: bash scripts/qualify.sh > /tmp/pwn\n"
                "      - run: bash scripts/../evil.sh\n"
                "      - run: cargo test --workspace\n"
                "      - run: bash scripts/qualify.sh ${{ secrets.TOKEN }}\n"
                "      - run: |\n"
                "          echo multiline\n",
                encoding="utf-8",
            )
            (planted_repo / ".github" / "workflows" / "release.yml").write_text(
                "jobs:\n"
                "  release:\n"
                "    runs-on: self-hosted\n"
                "    steps:\n"
                "      - run: bash scripts/qualify.sh --lane policy\n",
                encoding="utf-8",
            )
            planted_check = orh.check_local_qualification_policy(planted_repo)
            self.assertFalse(planted_check["ok"], planted_check)
            self.assertEqual(planted_check["state"], "blocked_workflow_nonportable")
            joined = "\n".join(planted_check["findings"])
            for needle in (
                "echo inline bypass",
                "&& curl",
                "& curl",
                "> /tmp/pwn",
                "scripts/../evil.sh",
                "cargo test --workspace",
                "references GitHub secrets",
                "multiline inline run block",
            ):
                self.assertIn(needle, joined, f"missing expected finding {needle!r} in {planted_check['findings']}")

            # Traversal version/target and empty/whitespace builder/signer MUST fail closed.
            bad_ver = orh.OfflineReleaseRehearsalRunner(_req(base / "bad_ver", version="../escape")).run()
            self.assertFalse(bad_ver.ok)
            self.assertEqual(bad_ver.receipt["errorCode"], "invalid_version")

            bad_tgt = orh.OfflineReleaseRehearsalRunner(
                _req(base / "bad_tgt", targets=["../evil-target"])
            ).run()
            self.assertFalse(bad_tgt.ok)
            self.assertEqual(bad_tgt.receipt["errorCode"], "invalid_targets")

            empty_signer = orh.OfflineReleaseRehearsalRunner(
                _req(base / "empty_signer", signer="   ")
            ).run()
            self.assertFalse(empty_signer.ok)
            self.assertEqual(empty_signer.state, "blocked_authority")
            self.assertEqual(empty_signer.receipt["errorCode"], "invalid_authority")

            # Live repo check-workflows + full offline CLI run under stripped hosted env!
            env = orh.build_offline_env()
            wf_proc = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "offline_release_harness.py"), "check-workflows"],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            wf_json = json.loads(wf_proc.stdout)
            self.assertTrue(wf_json["ok"], wf_json)
            self.assertEqual(wf_json["supplementaryWorkflowDrift"], [], wf_json)
            self.assertGreater(wf_json["checkedRunSteps"], 0, wf_json)

            cli_work = base / "cli-work"
            run_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "offline_release_harness.py"),
                    "run",
                    "--work-dir", str(cli_work),
                    "--release-id", "rel:cli:v0.2.1",
                    "--version", "0.2.1",
                    "--targets", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
                    "--simulate-capacity", "sufficient",
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            run_json = json.loads(run_proc.stdout)
            self.assertTrue(run_json["ok"], run_json)
            self.assertEqual(run_json["state"], "published_verified")

            ver_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "offline_release_harness.py"),
                    "verify-receipt",
                    "--receipt", str(cli_work / "offline_release_rehearsal_receipt.json"),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            ver_json = json.loads(ver_proc.stdout)
            self.assertTrue(ver_json["ok"], ver_json)
            self.assertEqual(ver_json["receiptDigest"], run_json["receiptDigest"])


if __name__ == "__main__":
    unittest.main()
