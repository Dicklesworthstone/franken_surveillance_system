"""Fail-closed unit & fault-injection tests for TEST-ASSOCIATION-001 manifest builder & GATE-080 verifier."""

from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "scripts_test_association_001_manifest",
    REPO_ROOT / "scripts" / "test_association_001_manifest.py",
)
assert _SPEC is not None and _SPEC.loader is not None
tam = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tam)


class TestAssociation001Manifest(unittest.TestCase):
    def test_ql_geometry_wiring_present_for_all_required_targets(self) -> None:
        ok, missing = tam.check_ql_geometry_wiring(REPO_ROOT)
        self.assertTrue(ok, f"scripts/lanes/geometry.sh missing TEST-ASSOCIATION-001 targets: {missing}")

    def test_build_verify_and_fail_closed_fault_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = pathlib.Path(td) / "run_unit"
            run_dir.mkdir()
            stage_records = []
            for idx, pillar in enumerate(tam.REQUIRED_PILLARS, start=1):
                lp = run_dir / f"stage_{idx}.log"
                lp.write_text(
                    f"running 3 tests\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                    encoding="utf-8",
                )
                stage_records.append(
                    {
                        "stageId": f"stage_{idx}",
                        "pillar": pillar,
                        "kind": "cargo_test",
                        "expectedSuites": 1,
                        "durationMs": 12,
                        "logPath": str(lp),
                        "command": f"cargo test --test dummy_{idx}",
                    }
                )
            manifest, recs = tam.build_manifest(
                repo_root=REPO_ROOT,
                run_dir=run_dir,
                stage_records=stage_records,
                stamp="20261216T000000Z",
                validity_seconds=3600,
            )
            self.assertEqual(manifest["status"], "passed")
            self.assertEqual(len(recs), 4)
            mp = run_dir / "manifest.json"
            self.assertTrue(tam.verify_manifest(mp)["verified"])

            # Fault 1: Expired manifest refused.
            exp = tam.verify_manifest(mp, now_epoch_s=int(manifest["expiresEpochS"]) + 10)
            self.assertFalse(exp["verified"])
            self.assertEqual(exp["error"], "ERR-MANIFEST-EXPIRED")

            # Fault 2: Tampered stage log refused.
            lp1 = run_dir / "stage_1.log"
            orig = lp1.read_bytes()
            lp1.write_bytes(orig + b"\ntampered")
            tamp = tam.verify_manifest(mp)
            self.assertFalse(tamp["verified"])
            self.assertIn("ERR-STAGE-LOG-TAMPERED", tamp["error"])
            lp1.write_bytes(orig)

            # Fault 3: Secret canary leak refused during build_manifest.
            secret_lp = run_dir / "stage_secret.log"
            canary = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
            secret_lp.write_text(
                f"{canary}\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                encoding="utf-8",
            )
            bad_stages = list(stage_records)
            bad_stages[0] = {**bad_stages[0], "logPath": str(secret_lp)}
            with self.assertRaises(RuntimeError):
                tam.build_manifest(
                    repo_root=REPO_ROOT,
                    run_dir=run_dir,
                    stage_records=bad_stages,
                    stamp="20261216T000001Z",
                )

    def test_cargo_log_parser_refuses_ignored_filtered_and_zero_passed(self) -> None:
        self.assertFalse(
            tam.parse_cargo_test_log("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")["valid"]
        )
        self.assertFalse(
            tam.parse_cargo_test_log("test result: ok. 4 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out")["valid"]
        )
        self.assertFalse(
            tam.parse_cargo_test_log("test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out")["valid"]
        )


if __name__ == "__main__":
    unittest.main()
