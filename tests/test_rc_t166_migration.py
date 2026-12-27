"""Installed, local RC-T166. Use the same recorded frame as RC-T152."""

import fcntl
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import test_rc_t152_plan as controls


class HistoricalMigration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controls.PlanAdmission.setUpClass()
        cls.site = controls.PlanAdmission()

    def plan(self, root):
        return self.site.run_ok("backup", "plan", "--root", root, "--allow-originals",
                                "--bundle", root.with_suffix(".backup"))

    def inspect(self, root):
        args = ["agent-inspect", "--root", root, "--allow-originals"]
        legacy = self.site.fss.with_name("fss-backup")
        original = subprocess.run([legacy, *args, "--json"], capture_output=True, timeout=30,
                                  check=True)
        self.assertFalse(original.stderr)
        report = self.site.run_ok("backup", *args)
        self.assertTrue(report == json.loads(original.stdout))
        return report

    def migrate(self, source, dest, pin=None, *, refused=False, readonly=False, fault="none"):
        args = [self.site.fss, "migrate", "--from", source, "--to", dest, "--json"]
        if pin is not None:
            args.extend(["--allow-originals", "--agent-history", pin])
        if readonly:
            args = ["bwrap", "--bind", "/", "/", "--ro-bind", source, source, "--", *args]
        trace = os.getenv("FSS_TRACE_MIGRATION") == "1"
        before = controls.fingerprint(source)
        with tempfile.TemporaryDirectory(prefix="rc-t166-cost-") as directory:
            trace_file = Path(directory) / "counts"
            if trace:
                # Include the loader and bwrap. Count returned bytes, never buffer contents.
                args = ["strace", "-qq", "-f", "-s", "0", "-e",
                        "trace=read,write,readv,writev,pread64,pwrite64,connect,sendto",
                        "-o", trace_file, "--", *args]
            start = time.monotonic_ns()
            result = subprocess.run(args, capture_output=True, timeout=30, check=False)
            elapsed = time.monotonic_ns() - start
            io = None
            if trace:
                io = {"read": 0, "write": 0}
                for line in trace_file.read_text().splitlines():
                    self.assertNotRegex(line, r"\b(connect|sendto)\(")
                    found = re.search(r"\b(p?read|p?write)(?:v|64)?(?:\(| resumed>).* = (\d+)$", line)
                    if found:
                        io[found[1].lstrip("p")] += int(found[2])
                self.assertGreater(io["read"], 0)
                self.assertGreaterEqual(io["write"], len(result.stdout))
        self.assertEqual(controls.fingerprint(source), before)
        self.assertFalse(result.stderr)
        answer = controls.parse_strict_json(result.stdout.decode())
        print(json.dumps({
            "programs": self.site.programs, "case": fault, "readonly": readonly,
            "elapsed_ns": elapsed, "exit": result.returncode, "manifest_digest": pin,
            "approved": pin is not None, "expected_refusal": refused,
            "source_unchanged": controls.commitment(before),
            "destination": controls.commitment(controls.fingerprint(dest)) if dest.exists() else None,
            "logical_destination_bytes": sum(p.stat().st_size for p in dest.rglob("*") if p.is_file()),
            "process_io_bytes": io, "output_bytes": len(result.stdout),
            "error": answer.get("error_id"), "receipt": answer.get("receipt_digest"),
        }, sort_keys=True), flush=True)
        if refused:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(answer["error_id"], "ERR-MIGRATION-SOURCE-NOT-CLEAN-001")
            self.assertIn("backup plan", answer["recovery_hint"])
            self.assertTrue(answer["detail"])
            self.assertEqual(answer["correlation_id"], "corr-fss-" + answer["error_id"])
            self.assertEqual(answer["proof_handle"], "fss://proof/cli/migrate-refusal")
            self.assertFalse(answer["effect_started"])
            self.assertFalse(answer["retryable"])
            self.assertFalse(dest.exists())
            self.assertNotIn(os.fsencode(source), result.stdout)
        else:
            self.assertEqual(result.returncode, 0, answer.get("detail"))
            self.assertTrue(answer["semantic_equivalence_verified"])
            self.assertEqual(json.loads((dest / "migration_receipt.json").read_bytes()), answer)
        return answer

    def test_explicit_history_is_recoverable_but_never_live(self):
        with tempfile.TemporaryDirectory(prefix="rc-t166-") as d:
            v1, v2, restored = (Path(d) / child for child in ("v1", "v2", "restored"))
            self.site.commission(v1, "v1")
            session = self.site.session(v1)
            original = self.inspect(v1)
            self.assertEqual(original["agent_state"]["session_count"], 1)
            self.assertFalse(original["restore_fence_present"])
            self.migrate(v1, v2, refused=True, fault="ordinary")
            self.migrate(v1, v2, controls.EXPECTED, refused=True, fault="unrelated")
            pin = self.plan(v1)["manifest_digest"]
            result = self.migrate(v1, v2, pin, readonly=True)
            files = [p.relative_to(v1) for p in (v1 / "agent").rglob("*")
                     if p.is_file() and p.name != "LOCK"]
            self.assertEqual(result["agent_files_verified"], len(files))
            for path in files:
                self.assertEqual((v2 / path).read_bytes(), (v1 / path).read_bytes())
                self.assertFalse((v2 / path).samefile(v1 / path))
            self.assertTrue((v2 / "agent/sessions/HISTORY_LOCK").is_file())
            self.assertFalse((v2 / "agent/sessions/LOCK").exists())
            self.assertIn("historical_migration_lock", json.dumps(
                self.site.run_ok("doctor", "--root", v2)))
            self.assertEqual(self.plan(v1)["manifest_digest"], pin)
            v2 = v2.rename(v2.with_suffix(".moved"))
            self.site.restore(v2, restored, "reference-native-with-agent-v2")
            for root in (v2, restored):
                before = controls.fingerprint(root)
                report = self.inspect(root)
                self.assertTrue(report["historical_only"])
                self.assertFalse(report["authority_granted"])
                self.assertEqual(report["restore_fence_present"], root == restored)
                for key in ("agent_state", "sessions", "workspace_revisions", "claims",
                            "cases", "publications"):
                    self.assertTrue(report[key] == original[key], key)
                self.site.compare(root, session, "migrated-historical", controls.INVALID)
                attempt = subprocess.run([
                    self.site.fss, "session", "open", "--root", root, "--principal",
                    controls.PRINCIPAL, "--mission-text", "New work", "--objective", "No effects",
                    "--budget-tokens", "100000", "--json",
                ], capture_output=True, timeout=30, check=False)
                self.assertEqual(attempt.returncode, 5)
                response = json.loads(attempt.stdout)
                self.assertEqual(response["errorId"], controls.INVALID)
                self.assertIn("agent-inspect", " ".join(response["degradation"]))
                self.assertEqual(controls.fingerprint(root), before)
            # Reproduce the old orphaned copy. Do not synthesize a live owner on read.
            (v2 / "agent/sessions/HISTORY_LOCK").rename(Path(d) / "held")
            before = controls.fingerprint(v2)
            for args in (["doctor", "--root", v2],
                         ["backup", "plan", "--root", v2, "--allow-originals"],
                         ["session", "orient", "--root", v2, "--session", session,
                          "--principal", controls.PRINCIPAL]):
                probe = subprocess.run([self.site.fss, *args, "--json"], capture_output=True,
                                       check=False, timeout=30)
                self.assertNotEqual(probe.returncode, 0)
                payload = json.loads(probe.stdout)
                if args[0] == "doctor":
                    self.assertIn("agent_session_owner_unverified", json.dumps(payload))
                if args[0] == "session":
                    self.assertEqual(payload["errorId"], controls.INVALID)
                    self.assertIn("original V1", " ".join(payload["degradation"]))
                self.assertEqual(controls.fingerprint(v2), before)

    def test_no_agent_and_fresh_native_session(self):
        with tempfile.TemporaryDirectory(prefix="rc-t166-") as d:
            v1, v2 = Path(d) / "v1", Path(d) / "v2"
            self.site.commission(v1, "v1")
            self.migrate(v1, v2, self.plan(v1)["manifest_digest"], refused=True, fault="no-agent")
            receipt = self.migrate(v1, v2)
            self.assertEqual(receipt["agent_files_verified"], 0)
            self.assertEqual(self.plan(v2)["profile"], "reference-native-v2")
            self.site.session(v2)
            self.assertEqual(self.plan(v2)["profile"], "reference-native-with-agent-v2")

    def test_pin_survives_relative_paths_and_refuses_an_unavailable_original(self):
        with tempfile.TemporaryDirectory(prefix="rc-t166-") as d:
            source, dest = Path(d) / "site", Path(d) / "out"
            self.site.commission(source, "v1")
            self.site.session(source)
            pin = self.plan(source)["manifest_digest"]
            before = controls.fingerprint(source)
            args = [self.site.fss, "migrate", "--from", "./site", "--to", "out",
                    "--allow-originals", "--agent-history", pin, "--json"]
            parked = source.rename(Path(d) / "parked")
            missing = subprocess.run(args, cwd=d, capture_output=True, check=False, timeout=30)
            self.assertNotEqual(missing.returncode, 0)
            self.assertFalse(source.exists())
            self.assertFalse(dest.exists())
            self.assertFalse(json.loads(missing.stdout)["effect_started"])
            parked.rename(source)
            result = subprocess.run(args, cwd=d, capture_output=True, check=False, timeout=30)
            self.assertEqual(result.returncode, 0)
            self.assertFalse(result.stderr)
            self.assertGreater(json.loads(result.stdout)["agent_files_verified"], 0)
            self.assertEqual(controls.fingerprint(source), before)
            self.assertEqual(self.plan(source)["manifest_digest"], pin)
            self.assertEqual(self.inspect(source)["sessions"], self.inspect(dest)["sessions"])

    def test_live_writers_stale_preview_missing_owner_and_torn_pin(self):
        with tempfile.TemporaryDirectory(prefix="rc-t166-") as d:
            source, dest = Path(d) / "v1", Path(d) / "v2"
            self.site.commission(source, "v1")
            self.site.session(source)
            stale = self.plan(source)["manifest_digest"]
            self.site.session(source, "Second session")
            pin = self.plan(source)["manifest_digest"]
            self.assertNotEqual(stale, pin)
            self.migrate(source, dest, stale, refused=True, fault="stale")
            for path in ("agent/sessions/LOCK", "agent/sessions/journal.fssj",
                         "agent/publications/LOCK", "agent/publications/spool/LOCK",
                         "objects/LOCK", "objects/spool/LOCK", "ledger/journal.fssj",
                         "effects/journal.fssj"):
                with self.subTest(writer=path), (source / path).open("rb") as writer:
                    fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.migrate(source, dest, pin, refused=True, fault=f"held-{path}")
            lock = source / "agent/sessions/LOCK"
            moved = lock.rename(Path(d) / "held")
            self.migrate(source, dest, pin, refused=True, fault="missing-owner")
            moved.rename(lock)
            alias = Path(d) / "copy"
            os.link(lock, alias)
            self.migrate(source, dest, pin, refused=True, fault="shared-owner")
            # Use a new source for the torn pin so the shared lock cannot mask it.
            source = Path(d) / "another"
            self.site.commission(source, "v1")
            self.site.session(source)
            pin = self.plan(source)["manifest_digest"]
            (source / "agent/sessions/ROOT").write_bytes(b"incomplete")
            self.migrate(source, dest, pin, refused=True, fault="torn-pin")


if __name__ == "__main__":
    unittest.main()
