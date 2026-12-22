"""Unit, fail-closed parser, tamper, expiry, secret-canary, and QL-PRIVACY-001 wiring tests for TEST-PRIVACY-001."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "test_privacy_001_manifest_mod",
    REPO_ROOT / "scripts" / "test_privacy_001_manifest.py",
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestPrivacy001Manifest(unittest.TestCase):
    def test_cargo_log_parser_refuses_zero_failed_ignored_filtered_or_missing_suites(self) -> None:
        ok_log = (
            "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        )
        parsed = MOD.parse_cargo_test_log(ok_log, expected_suites=2)
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["passed"], 8)
        self.assertEqual(parsed["suites"], 2)

        # Missing expected suite count fails closed.
        self.assertFalse(MOD.parse_cargo_test_log(ok_log, expected_suites=3)["valid"])

        for bad in (
            "no summary line here",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
            "test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out",
            "test result: ok. 3 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out",
            "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out",
        ):
            self.assertFalse(MOD.parse_cargo_test_log(bad)["valid"], f"should refuse: {bad}")

    def test_ql_privacy_wiring_covers_all_required_targets(self) -> None:
        wired, missing = MOD.check_ql_privacy_wiring(REPO_ROOT)
        self.assertTrue(wired, f"missing QL-PRIVACY-001 targets: {missing}")

    def test_manifest_build_verify_tamper_expiry_and_secret_canary_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = pathlib.Path(td)
            stages = []
            for idx, pillar in enumerate(MOD.REQUIRED_PILLARS, start=1):
                lp = run_dir / f"stage_{idx}.log"
                lp.write_text(
                    f"running 4 tests\ntest result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    encoding="utf-8",
                )
                stages.append(
                    {
                        "stageId": f"st_{pillar}",
                        "pillar": pillar,
                        "kind": "cargo_test",
                        "expectedSuites": 1,
                        "durationMs": 25,
                        "logPath": str(lp),
                        "command": f"cargo test --test {pillar}",
                    }
                )

            manifest, recs = MOD.build_manifest(
                repo_root=REPO_ROOT,
                run_dir=run_dir,
                stage_records=stages,
                stamp="20261215T183000Z",
                validity_seconds=3600,
            )
            self.assertEqual(manifest["status"], "passed")
            self.assertEqual(manifest["totalRustTestsPassed"], 16)
            self.assertEqual(len(recs), 4)

            mpath = run_dir / "manifest.json"
            self.assertTrue(MOD.verify_manifest(mpath)["verified"])

            # Expired manifest refuses fail-closed.
            self.assertEqual(
                MOD.verify_manifest(mpath, now_epoch_s=manifest["expiresAtEpochS"] + 1)["error"],
                "ERR-MANIFEST-EXPIRED",
            )

            # Tampered log refuses fail-closed.
            (run_dir / "stage_1.log").write_text("tampered\n", encoding="utf-8")
            self.assertIn("ERR-STAGE-LOG-DIGEST-MISMATCH", MOD.verify_manifest(mpath)["error"])

            # Secret canary in stage log refuses during build!
            secret_log = run_dir / "secret.log"
            canary = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
            secret_log.write_text(
                f"{canary}\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                encoding="utf-8",
            )
            bad_stages = list(stages)
            bad_stages[0] = {**stages[0], "logPath": str(secret_log)}
            with self.assertRaises(RuntimeError):
                MOD.build_manifest(
                    repo_root=REPO_ROOT,
                    run_dir=run_dir,
                    stage_records=bad_stages,
                    stamp="20261215T183001Z",
                )


if __name__ == "__main__":
    unittest.main()
