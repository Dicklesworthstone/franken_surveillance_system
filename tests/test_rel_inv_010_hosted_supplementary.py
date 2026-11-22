#!/usr/bin/env python3
"""tests/test_rel_inv_010_hosted_supplementary.py — Conformance tests for
REL-INV-010 (`fss-x4a.29.16.10`): hosted CI is supplementary.
"""

from __future__ import annotations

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

import rel_inv_checker  # noqa: E402


class TestRelInv010HostedSupplementary(unittest.TestCase):
    def test_release_decision_matrix_enforces_local_authority_over_hosted_ci(self) -> None:
        # 1. Local pass + hosted unavailable/throttled/queued -> release ADMITTED (hosted not required).
        for hosted in ("unavailable", "throttled", "queued", "absent"):
            dec = rel_inv_checker.evaluate_release_authority_decision(
                local_native_status="passed",
                hosted_ci_status=hosted,
            )
            self.assertEqual(dec["decision"], "admit_release", dec)
            self.assertEqual(dec["authority"], "local_dsr_receipt")
            self.assertFalse(dec["hostedOverrodeLocal"])

        # 2. Local FAIL + hosted GREEN -> MUST REFUSE (hosted green NEVER overrides local/native failure!).
        override_attempt = rel_inv_checker.evaluate_release_authority_decision(
            local_native_status="failed",
            hosted_ci_status="passed",
        )
        self.assertEqual(override_attempt["decision"], "refuse_release")
        self.assertEqual(override_attempt["errorCode"], "hosted_cannot_override_local_failure")
        self.assertFalse(override_attempt["hostedOverrodeLocal"])

        # 3. Local PASS + hosted FAIL -> MUST INVESTIGATE (hosted failures reveal problems and must be investigated!).
        hosted_fail = rel_inv_checker.evaluate_release_authority_decision(
            local_native_status="passed",
            hosted_ci_status="failed",
        )
        self.assertEqual(hosted_fail["decision"], "investigate_hosted_signal")
        self.assertTrue(hosted_fail["requiresInvestigation"])

        # 4. Local missing/indeterminate + hosted GREEN -> MUST REFUSE (hosted green is never standalone release evidence!).
        no_local = rel_inv_checker.evaluate_release_authority_decision(
            local_native_status="missing",
            hosted_ci_status="passed",
        )
        self.assertEqual(no_local["decision"], "refuse_release")
        self.assertEqual(no_local["errorCode"], "missing_local_dsr_authority")

    def test_live_repo_rel_inv_010_conformance_passes_all_scenarios(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-010-") as td:
            work = Path(td)
            res = rel_inv_checker.check_rel_inv_010(REPO_ROOT, work)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verdict"], "passed")
            self.assertEqual(res["invariantId"], "REL-INV-010")
            self.assertGreaterEqual(res["scenarioCount"], 7)
            self.assertEqual(res["scenariosPassed"], res["scenarioCount"])
            self.assertTrue(Path(res["receiptPath"]).is_file())
            self.assertTrue(res["proofDigest"].startswith("sha256:"))

    def test_drift_to_hosted_authority_or_hosted_runner_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-010-drift-") as td:
            base = Path(td)
            fake_repo = base / "fake-repo"
            (fake_repo / "architecture").mkdir(parents=True)
            (fake_repo / ".github" / "workflows").mkdir(parents=True)
            (fake_repo / "LOCAL_QUALIFICATION_AND_RELEASE.md").write_text(
                "# Missing REL-INV-010\n", encoding="utf-8"
            )
            (fake_repo / "architecture" / "local_qualification.toml").write_text(
                'authority = "github_hosted"\ngithub_hosted_required = true\nworkflow_yaml_role = "release_authority"\n',
                encoding="utf-8",
            )
            (fake_repo / "architecture" / "release_qualification.json").write_text(
                json.dumps({"releaseAuthority": "github_actions", "hostedActionsRole": "authoritative"}),
                encoding="utf-8",
            )
            (fake_repo / ".github" / "workflows" / "release.yml").write_text(
                "jobs:\n  rel:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo bad\n",
                encoding="utf-8",
            )
            res = rel_inv_checker.check_rel_inv_010(fake_repo, base / "work")
            self.assertFalse(res["ok"])
            self.assertEqual(res["verdict"], "failed")
            self.assertGreaterEqual(len(res["findings"]), 5)

    def test_cli_entrypoint_emits_valid_json_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-rel-inv-010-cli-") as td:
            work = Path(td)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "rel_inv_checker.py"),
                    "check-rel-inv-010",
                    "--work-dir",
                    str(work),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=60,
            )
            doc = json.loads(proc.stdout)
            self.assertTrue(doc["ok"], doc)
            self.assertEqual(doc["invariantId"], "REL-INV-010")
            self.assertEqual(doc["scenariosPassed"], doc["scenarioCount"])


if __name__ == "__main__":
    unittest.main()
