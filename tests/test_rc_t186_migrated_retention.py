"""RC-T185/186. Real retained decisions, deletion and a stopped, fenced restore."""

import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path

from scripts.verify_agent_reply import strict_json
from tests.installed_contract import InstalledContract

SITE = "site:retention"
MEDIA = Path(__file__).resolve().parent / "fixtures/media/mjpeg"


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def tree(root):
    return {str(p.relative_to(root)): digest(p.read_bytes()) if p.is_file() else "directory"
            for p in sorted(root.rglob("*"))}


class MigratedDecisions(unittest.TestCase):
    def setUp(self):
        self.package = InstalledContract("fss-file", "fss-hold", "fss-event")
        temp = tempfile.TemporaryDirectory(prefix="t186-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.original = self.base / "v1"
        self.calls = []

    def invoke(self, tool, *args, refused=False):
        start = time.monotonic_ns()
        p = self.package.run(tool, *args, cwd=self.base, timeout=45)
        self.calls.append(dict(tool=tool, action=args[1] if args[0] in ("delete", "backup") else args[0],
                               elapsed_ns=time.monotonic_ns()-start, exit=p.returncode,
                               stdout=len(p.stdout), stderr=len(p.stderr),
                               answer=digest(p.stdout), diagnostic=digest(p.stderr)))
        self.assertEqual(p.returncode, 1 if refused else 0, self.calls[-1])
        if refused:
            self.assertFalse(p.stdout)
            return p.stderr.decode()
        self.assertFalse(p.stderr)
        return strict_json(p.stdout)

    def evidence(self, root, tool, verb, *args, refused=False):
        command = ("delete", verb) if tool == "fss-event" else (verb,)
        tail = () if tool == "fss-event" else ("--json",)
        return self.invoke(tool, *command, "--root", root, "--site", SITE, *args, *tail,
                           refused=refused)

    def record(self, filename, captured):
        media = MEDIA / filename
        row = self.evidence(self.original, "fss-file", "import", "--input", media,
                            "--sensor", "sensor:case", "--stream", "stream:case",
                            "--media-format", "mjpeg", "--receive-time-ns", "5000000000",
                            "--capture-start-ns", captured, "--capture-uncertainty-ns", "0",
                            "--assumed-fps", "30")
        self.assertEqual(row["input_sha256"], digest(media.read_bytes()))
        return row["import_identity"]

    def hold(self, verb, name, item):
        args = (self.original, "fss-hold", verb, "--hold-id", name, "--import-id", item,
                "--reason", "fixture")
        preview = self.evidence(*args)
        self.assertFalse(preview["result"]["authority_changed"])
        receipt = self.evidence(*args, "--approve", preview["approval_digest"])
        self.assertTrue(receipt["result"]["authority_changed"])
        self.assertEqual(receipt["result"]["record"], preview["result"]["record"])
        self.assertFalse(receipt["deletion_performed"])
        return receipt["result"]["record"]

    def policy(self, state, expected):
        opts = ("--sensor-id", "sensor:case", "--state", state,
                "--retain-for-ns", "1000000000", "--max-retained-source-bytes", "0",
                "--expected-policy", expected or "none",
                "--attested-now-ns", "6000000000:6000000000", "--reason", "fixture")
        preview = self.evidence(self.original, "fss-event", "policy-plan", *opts)
        receipt = self.evidence(self.original, "fss-event", "policy-commit", *opts,
                                "--approve", preview["approval_digest"])
        self.assertEqual(receipt["outcome"], "committed")
        self.assertFalse(receipt["media_deleted"])
        self.assertFalse(receipt["automatic_deletion_authorized"])
        self.assertEqual(receipt["policy"], preview["policy"])
        self.assertEqual(receipt["policy"]["predecessor"], expected)
        return receipt["policy"]

    def inspect(self, root, records, policy, plan):
        before = tree(root)
        holds = self.evidence(root, "fss-hold", "list")
        self.assertEqual(holds["result"]["active_holds"], 1)
        self.assertEqual(holds["result"]["records"], records)
        self.assertFalse(holds["deletion_performed"])
        policies = self.evidence(root, "fss-event", "policy-show")
        self.assertEqual(policies["policies"], [policy])
        self.assertFalse(policies["automatic_deletion_authorized"])
        self.assertEqual(policies["writes"], "none")
        held, released = (r["import_identity"] for r in records)
        verified = self.evidence(root, "fss-file", "verify", "--import-id", held)
        self.assertFalse(verified["deployment_mutated"])
        self.assertEqual(verified["verified_source_sha256"],
                         digest((MEDIA / "mjpeg_clean_3frames.mjpeg").read_bytes()))
        denied = self.evidence(root, "fss-file", "verify", "--import-id", released, refused=True)
        self.assertIn(f"import {released} was deleted under deletion plan {plan}", denied)
        self.assertEqual(tree(root), before)
        return dict(anchor=holds["anchor"], read_bytes=verified["payload_read_bytes"],
                    attempts=verified["payload_read_attempts"], tree=digest(json.dumps(before).encode()))

    def backup(self, verb, *args):
        return self.invoke("fss", "backup", verb, *args, "--allow-originals", "--json")

    def test_preserve_decisions_without_reauthorizing_a_deleted_peer(self):
        protected = self.record("mjpeg_clean_3frames.mjpeg", "2000000000")
        free = self.record("mjpeg_dimension_change.mjpeg", "2000000001")
        self.assertNotEqual(protected, free)
        guard = self.hold("place", "guard", protected)
        review = self.hold("place", "review", free)
        release = self.hold("release", "review", free)
        self.assertEqual(release["predecessor"], review["record_digest"])
        self.assertEqual([guard["state"], release["state"]], ["held", "released"])
        enabled = self.policy("enabled", None)
        self.assertTrue(enabled["affected_plan_digest"])
        disabled = self.policy("disabled", enabled["policy_digest"])
        self.assertEqual([enabled["generation"], disabled["generation"]], ["1", "2"])

        preview = self.evidence(self.original, "fss-event", "plan", "--import-id", free)
        self.assertEqual(preview["scope"]["id"], free)
        deletion = preview["plan_digest"]
        outcome = self.evidence(self.original, "fss-event", "commit", "--plan", deletion,
                                "--approve", preview["approval_digest"])
        self.assertEqual(outcome["outcome"], "completed")
        expected = ([guard, release], disabled, deletion)
        original = self.inspect(self.original, *expected)
        packed, bundle, restored = (self.base / s for s in ("v2", "bundle", "restored"))
        source = tree(self.original)
        receipt = self.invoke("fss", "migrate", "--from", self.original, "--to", packed, "--json")
        self.assertEqual(tree(self.original), source)
        self.assertTrue(receipt["semantic_equivalence_verified"])
        self.assertEqual(receipt["holds_migrated"], 2)
        self.assertGreater(receipt["tombstones_migrated"], 0)
        self.assertEqual(receipt["source_v1_anchor"]["state_root"], original["anchor"]["authorityRoot"])
        self.original.rename(self.base / "offline-v1")
        native = self.inspect(packed, *expected)
        self.assertEqual(receipt["dest_v2_anchor"]["state_root"], native["anchor"]["authorityRoot"])
        frozen = tree(packed)
        plan = self.backup("plan", "--root", packed, "--bundle", bundle)
        self.assertEqual(plan["source_anchor"], native["anchor"])
        pin = plan["manifest_digest"]
        self.assertEqual(plan["approval_digest"], pin)
        flags = ("--bundle", bundle, "--approve", pin)
        made = self.backup("create", "--root", packed, *flags)
        self.assertEqual(made["manifest_digest"], pin)
        self.assertEqual(tree(packed), frozen)
        packed.rename(self.base / "offline-v2")
        contents = tree(bundle)
        self.assertEqual(self.backup("inspect", *flags)["status"], "verified")
        fence = self.backup("restore", "--root", restored, *flags)["restoration"]
        self.assertTrue(fence["alert_effects_disabled"])
        self.assertFalse(fence["effect_reconciliation_performed"])
        self.assertEqual(tree(bundle), contents)
        bundle.rename(self.base / "offline-bundle")
        final = self.inspect(restored, *expected)
        self.assertEqual(final["anchor"], fence["destination_anchor"])
        self.assertEqual(final["anchor"]["capsuleSequence"], native["anchor"]["capsuleSequence"]+1)
        self.assertNotEqual(final["anchor"]["authorityRoot"], native["anchor"]["authorityRoot"])
        again = self.backup("plan", "--root", restored, "--bundle", self.base / "next")
        self.assertEqual(again["source_anchor"], final["anchor"])
        self.assertNotEqual(again["manifest_digest"], pin)
        self.package.check()
        print(json.dumps(dict(programs=self.package.programs, schema_bundle=self.package.pin,
                              original=original, native=native, restored=final,
                              migration=receipt["receipt_digest"], manifest=pin, deletion=deletion,
                              fence=fence["fence_digest"], bytes=[plan["total_bytes"], again["total_bytes"]],
                              calls=self.calls), sort_keys=True), flush=True)
