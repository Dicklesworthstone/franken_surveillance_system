"""Failures that must stay visible when replaying historic bridge claims."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class Producer(unittest.TestCase):
    def test_discovery_and_execution_must_name_one_binary_below_target(self):
        import rc_t36_evidence as evidence
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = f"target/debug/deps/{evidence.HARNESS}-abcd"
            discovery = f"  Running tests/{evidence.HARNESS}.rs ({binary})\n"
            self.assertEqual(evidence.harness(root, Path("target"), discovery * 2), root / binary)
            for log in (discovery, discovery * 3, discovery + discovery.replace("-abcd", "-ffff"),
                        discovery.replace("target/", "other/") * 2):
                with self.assertRaisesRegex(ValueError, "ERR-RC53-HARNESS"):
                    evidence.harness(root, Path("target"), log)

    def test_old_binary_mixed_fixture_and_replaced_source_are_refused(self):
        import rc_t36_evidence as evidence
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in evidence.INPUTS:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
            (root / "rust-toolchain.toml").write_bytes((ROOT / "rust-toolchain.toml").read_bytes())
            target = root / "crates/fss-qual-sim/src/lib.rs"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"mod slo_release_001;")
            binding = evidence.capture(root)
            binary = root / "binary"
            binary.write_bytes(b"first build")
            row = {"schema": "fss.rc_t36.stage.v2", "basis": binding["basis"],
                   "executable": "sha256:" + hashlib.sha256(binary.read_bytes()).hexdigest(),
                   "case": "refusal", "seed": 36036,
                   "replay_command": "bash scripts/e2e/rc_t36_contract.sh --working-tree",
                   "source_digest": binding["inputs"][evidence.COST],
                   "fixture_digest": binding["inputs"][evidence.MATRIX]}
            self.assertEqual(evidence.validate(root, binding, [row], binary), row["executable"])
            for field in ("schema", "basis", "source_digest", "fixture_digest", "seed", "replay_command"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    evidence.validate(root, binding, [{**row, field: "stale"}], binary)
            with self.assertRaisesRegex(ValueError, "DUPLICATE"):
                evidence.validate(root, binding, [row, row], binary)
            binary.write_bytes(b"old build")
            with self.assertRaisesRegex(ValueError, "STALE-EXECUTABLE"):
                evidence.validate(root, binding, [row], binary)
            binary.write_bytes(b"first build")
            target.write_bytes(b"mod another_module;")
            with self.assertRaisesRegex(ValueError, "SOURCE-CHANGED"):
                evidence.validate(root, binding, [row], binary)

    def test_receipt_reuse_is_refused_before_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            prior = Path(tmp) / "rc_t36_git_archive_summary.json"
            prior.write_text('{"status":"PASS"}')
            run = subprocess.run(
                ["bash", "scripts/e2e/rc_t36_contract.sh", "no-such-rc53-commit", "--out-dir", tmp],
                cwd=ROOT, capture_output=True, timeout=15, text=True, check=False,
            )
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(prior.read_text(), '{"status":"PASS"}')
            self.assertIn("ERR-RC53-REUSED-OUTPUT", run.stderr)

    def test_symlink_cannot_redirect_a_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            prior = Path(tmp) / "rc_t36_working_tree_summary.json"
            prior.symlink_to(Path(tmp) / "elsewhere")
            result = subprocess.run(
                ["bash", "scripts/e2e/rc_t36_contract.sh", "--working-tree", "--out-dir", tmp],
                env={**os.environ, "FSS_RC_T36_TIMEOUT_SECS": "0"}, cwd=ROOT,
                capture_output=True, timeout=15, text=True, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(prior.exists())


class Ledger(unittest.TestCase):
    def setUp(self):
        import rc53_bridge_reconciliation as audit
        self.audit = audit
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.child = audit.EPIC + ".67"
        self.run_path = "scripts/e2e/rc_t36_contract.sh"
        self.put(self.run_path, b"cargo test -p fss-core --test release_test\n")
        self.put("crates/fss-core/tests/release_test.rs", b"#[test]\nfn release_case() {}")
        self.put(".beads/issues.jsonl", b'{"id":"historic","status":"open"}\n')
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "--", ".beads/issues.jsonl", "scripts", "crates"],
                       cwd=self.root, check=True)
        subprocess.run(["git", "-c", "user.email=test@example.invalid", "-c", "user.name=Test",
                        "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"],
                       cwd=self.root, check=True)
        self.commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.root, text=True).strip()

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_same_head_dirty_source_wrong_ref_and_missing_named_test(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        row = tree.artifact(self.run_path)
        self.assertEqual(row["state"], "exact")
        self.assertEqual(row["targets"][0]["state"], "exact")
        (self.root / "crates/fss-core/tests/release_test.rs").unlink()
        self.assertEqual(tree.artifact(self.run_path)["targets"][0]["state"], "missing")
        self.put(self.run_path, b"exit 0")
        self.assertEqual(tree.artifact(self.run_path)["state"], "stale")
        for ref in ("HEAD", "0" * 40):
            with self.assertRaisesRegex(ValueError, "ERR-RC53-REF"):
                self.audit.Snapshot(self.root, ref)

    def test_clean_export_is_checked_against_commit_not_against_dirty_local_files(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp)
            data = subprocess.check_output(["git", "archive", self.commit], cwd=self.root)
            subprocess.run(["tar", "-x", "-C", tmp], check=True, input=data)
            self.put(self.run_path, b"wrong\n")
            self.assertEqual(tree.verify_export(export, [self.run_path]), 1)
            (export / self.run_path).write_bytes(b"wrong\n")
            with self.assertRaisesRegex(ValueError, "ERR-RC53-EXPORT"):
                tree.verify_export(export, [self.run_path])
            with self.assertRaisesRegex(ValueError, "ERR-RC53-EXPORT"):
                tree.verify_export(self.root, [self.run_path])

    def test_explicit_migration_requires_a_runner_and_test(self):
        old = "crates/fss-ledger/tests/slo_recovery_001_qualification_contract.rs"
        new = old.replace("fss-ledger", "fss-qual-sim")
        self.put(new, b"#[test]\nfn recovers_cold() {}")
        tree = self.audit.Snapshot(self.root, self.commit)
        self.assertEqual(tree.artifact(old)["state"], "missing")
        self.put("scripts/e2e/rc_t35_contract.sh",
                 b'run_bounded_cargo "held out" \\\n  cargo test -p fss-qual-sim \\\n    --test slo_recovery_001_qualification_contract')
        moved = tree.artifact(old)
        self.assertEqual(moved["state"], "migrated")
        self.assertEqual(moved["replacement"]["state"], "local_only")
        self.assertEqual(moved["replacement"]["tests"], ["recovers_cold"])
        self.put(new, b"// #[test]\n// fn recovers_cold() {}")
        self.assertEqual(tree.artifact(old)["state"], "missing")

    def test_blocker_parent_drift_and_duplicate_ids(self):
        rows = [{"id": self.child, "status": "closed", "dependencies": [
            {"type": "blocks", "depends_on_id": "gate"},
            {"type": "parent-child", "depends_on_id": self.audit.EPIC}]}]
        ledger = self.audit.index(rows)
        self.assertEqual(self.audit.blockers(ledger), [(self.child, "gate", "unknown")])
        ledger["gate"] = {"id": "gate", "status": "in_progress"}
        self.assertEqual(self.audit.blockers(ledger), [(self.child, "gate", "in_progress")])
        ledger["gate"]["status"] = "closed"
        self.assertFalse(self.audit.blockers(ledger))
        self.assertNotEqual(self.audit.identity(rows[0]), self.audit.identity({**rows[0], "dependencies": []}))
        with self.assertRaisesRegex(ValueError, "ERR-RC53-DUPLICATE"):
            self.audit.index(rows + rows)

    def test_explicit_parent_and_historical_open_blocker_are_not_current_debt(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        parent = {"type": "parent-child", "depends_on_id": self.audit.EPIC}
        row = {"id": "original-stable-id", "status": "closed", "dependencies": [parent]}
        old = {**row, "status": "open", "dependencies": [parent, {"type": "blocks", "depends_on_id": "old"}]}
        live = self.audit.index([row])
        report = self.audit.inventory(tree, live, live, self.audit.index([old]))
        self.assertEqual(report["bridge"]["live"], {"closed": 1})
        self.assertEqual(report["closedRows"][0]["residuals"],
                         ["unexercised", "commit_drift", "no_literal_artifact"])

    def test_unexported_claim_is_visible_without_assigning_closure_debt(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        row = {"id": self.child, "status": "open"}
        exported = self.audit.index([row])
        live = self.audit.index([{**row, "status": "in_progress"}])
        report = self.audit.inventory(tree, live, exported, exported)
        self.assertEqual(report["closedRows"], [])
        self.assertEqual(report["trackerDrift"][0]["id"], self.child)
        self.assertEqual(report["trackerDrift"][0]["live"]["status"], "in_progress")
        self.assertEqual(report["trackerDrift"][0]["export"]["status"], "open")

    def test_instructions_and_comments_are_leads_never_closure_evidence(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        handoff = "docs/SESSION_HANDOFF_01.md"
        self.put(handoff, self.child.encode())
        target = "crates/fss-core/tests/release_test.rs"
        row = {"id": self.child, "status": "closed", "description": self.run_path}
        old = self.audit.index([row])
        live = self.audit.index([{**row, "comments": [{"text": f"Try {target}"}]}])
        report = self.audit.inventory(tree, live, old, old)
        finding = report["closedRows"][0]
        self.assertEqual(finding["references"], {})
        self.assertEqual(finding["handoffs"], ["local/" + handoff])
        self.assertIn("no_literal_artifact", finding["residuals"])
        self.assertEqual(finding["leads"][target], ["live/comment"])
        self.assertIn("commit/description", finding["leads"][self.run_path])
        self.assertEqual(report["artifacts"][target]["state"], "exact")
        self.assertIn(target, self.audit.export_inputs(report))
        self.assertEqual(report["credited"], 0)

    def test_old_evidence_is_never_credited_and_paths_stay_scoped(self):
        tree = self.audit.Snapshot(self.root, self.commit)
        name = "qualification-artifacts/run_summary.json"
        self.put(name, json.dumps({"status": "PASS", "source_digest": "git:" + self.commit}).encode())
        self.assertEqual(tree.artifact(name)["proof"], "unexercised")
        self.put(name, json.dumps({"status": "PASS", "source_digest": "working-tree:" + self.commit}).encode())
        self.assertEqual(tree.artifact(name)["proof"], "stale")
        self.put(name, b'{"status":"PASS","status":"PASS"}')
        self.assertEqual(tree.artifact(name)["proof"], "invalid")
        self.put(name, b'{"status":"INCOMPLETE"}')
        self.assertEqual(tree.artifact(name)["proof"], "incomplete")
        summary = {"schema": "fss.rc_t36.summary.v2", "status": "PASS", "anchor": "git:" + self.commit}
        self.assertEqual(tree.proof(json.dumps(summary)), "invalid")
        summary.update(dict.fromkeys(("executable", "source_digest", "stagesDigest", "logDigest"),
                                     "sha256:" + "a" * 64))
        self.assertEqual(tree.proof(json.dumps(summary)), "unexercised")
        summary["anchor"] = "working-tree"
        self.assertEqual(tree.proof(json.dumps(summary)), "stale")
        target = self.root / name
        target.unlink()
        target.symlink_to(self.root / self.run_path)
        self.assertEqual(tree.artifact(name)["state"], "unsafe")
        self.assertEqual(tree.artifact("scripts/../.beads/issues.jsonl")["state"], "unsafe")
        self.assertEqual(tree.artifact("scripts/./e2e/rc_t36_contract.sh")["state"], "unsafe")


if __name__ == "__main__":
    unittest.main()
