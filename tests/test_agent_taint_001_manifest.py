"""Unit and fail-closed tamper/expiry/skip tests for TEST-AGENT-TAINT-001 proof manifest verifier."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "agent_taint_manifest_mod",
    REPO_ROOT / "scripts" / "test_agent_taint_001_manifest.py",
)
assert _SPEC is not None and _SPEC.loader is not None
tm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tm)


class TestAgentTaint001Manifest(unittest.TestCase):
    def test_ql_agent_wiring_contains_all_four_taint_targets(self) -> None:
        wired, missing = tm.check_ql_agent_wiring(REPO_ROOT)
        self.assertTrue(wired, f"QL-AGENT-001 missing taint targets: {missing}")

    def test_cargo_log_parser_refuses_zero_passed_ignored_or_failed(self) -> None:
        good = "test a ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        self.assertTrue(tm.parse_cargo_test_log(good)["valid"])
        for bad in (
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
            "test result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
            "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n",
            "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n",
            "no test summary at all\n",
        ):
            self.assertFalse(tm.parse_cargo_test_log(bad)["valid"])

    def test_manifest_build_verify_and_tamper_expiry_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rd = pathlib.Path(tmp)
            stages = []
            pillars = list(tm.REQUIRED_PILLARS)
            for i, tgt in enumerate(tm.REQUIRED_RUST_TARGETS):
                lp = rd / f"{tgt}.log"
                lp.write_text(
                    f"running 2 tests\ntest t1 ... ok\ntest t2 ... ok\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
                    encoding="utf-8",
                )
                stages.append(
                    {
                        "stageId": tgt,
                        "pillar": pillars[i],
                        "kind": "cargo_test",
                        "command": f"cargo test --test {tgt}",
                        "durationMs": 50,
                        "logPath": str(lp),
                    }
                )
            manifest, recs = tm.build_manifest(
                repo_root=REPO_ROOT, run_dir=rd, stage_records=stages, stamp="20261215T000000Z"
            )
            self.assertEqual(len(recs), 4)
            mp = rd / "manifest.json"
            self.assertTrue(tm.verify_manifest(mp)["verified"])

            # Expired manifest fails closed.
            exp_v = tm.verify_manifest(mp, now_epoch_s=manifest["expiresEpochS"] + 1)
            self.assertFalse(exp_v["verified"])
            self.assertEqual(exp_v["error"], "ERR-MANIFEST-EXPIRED")

            # Tampered log fails closed.
            first_log = rd / f"{tm.REQUIRED_RUST_TARGETS[0]}.log"
            orig = first_log.read_bytes()
            first_log.write_bytes(orig + b"\ntampered")
            tamp_v = tm.verify_manifest(mp)
            self.assertFalse(tamp_v["verified"])
            self.assertIn("ERR-STAGE-LOG-TAMPERED", tamp_v["error"])
            first_log.write_bytes(orig)

            # Tampered manifest digest fails closed.
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["owningLane"] = "FAKE"
            mp.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(tm.verify_manifest(mp)["error"], "ERR-MANIFEST-DIGEST-MISMATCH")


if __name__ == "__main__":
    unittest.main()
