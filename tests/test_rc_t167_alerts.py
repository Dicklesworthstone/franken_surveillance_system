"""RC-T167. Exercise installed alert boundaries with a local, silent observer."""

import fcntl
import json
import os
import select
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import test_rc_t152_plan as controls

UNSUPPORTED = "ERR-SCHEMA-UNSUPPORTED-001"
FENCED = "ERR-RESTORE-EFFECT-FENCED-001"
OP = "operation:unrelated"
PIN = controls.EXPECTED


def actions(session, relay):
    plan = {
        "intent": "alert", "session": session, "event_id": "event:unrelated",
        "relay": relay, "path": "/offline", "plaintext_approval": PIN, "deadline_ms": 100,
    }
    reconcile = {
        "intent": "reconcile", "operation_id": OP, "outcome": "not_delivered",
        "evidence": PIN, "statement": "Local test only",
    }
    for verb, request in [
        ("plan", plan), ("plan", {**plan, "approve": PIN}),
        ("commit", {"intent": "dispatch", "plan": controls.PLAN, "approve": PIN}),
        ("commit", reconcile), ("commit", {**reconcile, "approve": PIN}),
        ("cancel", {"operation_id": OP}), ("cancel", {"operation_id": OP, "approve": PIN}),
    ]:
        yield verb, request


def argv(verb, arguments):
    flags = {"operation_id": "operation", "outcome": "reconcile"}
    cli = [verb, "--json"]
    for key, value in arguments.items():
        if key != "intent" or verb == "plan":
            cli.extend(["--" + flags.get(key, key.replace("_", "-")), str(value)])
    return cli


class AlertAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controls.PlanAdmission.setUpClass()
        cls.site = controls.PlanAdmission()

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="rc-t167-")
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.relay = f"127.0.0.1:{self.listener.getsockname()[1]}"

    def call(self, root, case, mount, transport, verb, arguments, expected):
        cli = transport == "cli"
        cmd = ([self.site.fss, *argv(verb, arguments)] if cli else [self.site.mcp])
        cmd.extend(["--root", root, "--principal", controls.PRINCIPAL])
        if mount == "ro":
            cmd = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--", *cmd]
        request = None if cli else controls.tool_request(verb, arguments)
        before = controls.fingerprint(root)
        start = time.monotonic_ns()
        proc = subprocess.run(cmd, input=request, timeout=20, capture_output=True, check=False)
        elapsed = time.monotonic_ns() - start
        after = controls.fingerprint(root)
        self.assertFalse(select.select([self.listener], [], [], 0)[0], "unapproved connection")
        self.assertFalse(proc.stderr)
        self.assertEqual(proc.returncode, 5 if cli else 0)
        if cli:
            answer = controls.parse_strict_json(proc.stdout.decode())
        else:
            frames = [controls.parse_strict_json(s) for s in proc.stdout.decode().splitlines()]
            self.assertEqual([f["id"] for f in frames], [1, 2])
            result = frames[-1]["result"]
            self.assertTrue(result["isError"])
            self.assertEqual(len(result["content"]), 1)
            answer = controls.parse_strict_json(result["content"][0]["text"])
        leak = os.fsencode(root) in proc.stdout or b"ledger/journal.fssj" in proc.stdout
        print(json.dumps({
            "program": self.site.programs, "case": case, "mount": mount, "transport": transport,
            "command": verb, "intent": arguments.get("intent", verb), "approved": "approve" in arguments,
            "before": controls.commitment(before), "after": controls.commitment(after),
            "exit": proc.returncode, "elapsed_ns": elapsed, "bytes": len(proc.stdout),
            "expected": expected, "observed": answer.get("errorId"), "leak": leak,
            "safeRetry": answer.get("safeRetry"), "response": controls.commitment(answer),
        }, sort_keys=True), flush=True)
        self.assertFalse(leak)
        self.assertTrue(before == after, "refusal changed the deployment")
        self.site.validator.validate(self.site.schema, answer, self.site.schema_name)
        self.assertEqual(answer["outcome"], "refused")
        self.assertIsNone(answer["payload"])
        self.assertEqual(answer["errorId"], expected)
        guidance = " ".join(answer["degradation"])
        if expected in (FENCED, UNSUPPORTED, controls.INVALID):
            self.assertEqual(answer["safeRetry"], "no")
        if expected in (FENCED, UNSUPPORTED):
            self.assertEqual(answer["recoveryClass"], "operator_action_required")
            self.assertIn("restore" if expected == FENCED else "V2", guidance)
            self.assertIn("dispatch", guidance)
        if expected == controls.WRITER_BUSY:
            self.assertEqual(answer["recoveryClass"], "backoff")
            self.assertEqual(answer["safeRetry"], "yes_same_request")
        if case == "historical":
            self.assertIn("agent-inspect", guidance)
        return answer

    def check(self, root, session, case, expected, mounts=("rw",), *, wait=False, anchor=None):
        if anchor is None:
            anchor = self.site.run_ok("status", "--root", root)["anchor"]
        tests = list(actions(session, self.relay))
        if wait:
            tests.append(("wait", {"operation_id": OP, "deadline_ms": 1}))
        for mount in mounts:
            for verb, arguments in tests:
                with self.subTest(case=case, mount=mount, verb=verb,
                                  intent=arguments.get("intent"), approved="approve" in arguments):
                    want = "ERR-OP-RECEIPT-UNAVAILABLE-001" if verb == "wait" else expected
                    cli, mcp = [self.call(root, case, mount, via, verb, arguments, want)
                                for via in ("cli", "mcp")]
                    for key in ("contractBasis", "degradation", "proofPointers", "inputAnchor",
                                "errorId", "recoveryClass", "safeRetry"):
                        self.assertTrue(cli[key] == mcp[key], key)
                    self.assertEqual(cli["inputAnchor"]["authorityRoot"], anchor["state_root"])
                    self.assertEqual(cli["proofPointers"], [anchor["state_root"]])

    def test_native(self):
        site = self.base / "native"
        self.site.commission(site, "v2")
        session = self.site.session(site)
        self.check(site, session, "native", UNSUPPORTED, ("rw", "ro"), wait=True)
        site = site.rename(self.base / "moved")
        self.check(site, session, "relocated", UNSUPPORTED)
        self.assertFalse((site / "ledger/journal.fssj").exists())

    def test_converted_and_restored(self):
        v1, site, cold, restored = [self.base / k for k in ("v1", "v2", "cold", "restored")]
        self.site.commission(v1, "v1")
        self.site.run_ok("migrate", "--from", v1, "--to", site)
        self.site.restore(site, restored, "reference-native-v2")
        session = self.site.session(site)
        self.check(site, session, "converted", UNSUPPORTED, wait=True)
        self.site.restore(site, cold, "reference-native-with-agent-v2")
        self.check(cold, session, "historical", controls.INVALID, ("rw", "ro"))
        fresh = self.site.session(restored)
        self.check(restored, fresh, "restored", FENCED, ("rw", "ro"), wait=True)

    def test_busy_and_incomplete(self):
        site = self.base / "native"
        self.site.commission(site, "v2")
        session = self.site.session(site)
        anchor = self.site.run_ok("status", "--root", site)["anchor"]
        for path in ("LOCK", "ledger/LOCK", "effects/journal.fssj"):
            with (site / path).open("rb") as writer:
                fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.check(site, session, "held-" + path, controls.WRITER_BUSY, anchor=anchor)
        (site / "RESTORE_INCOMPLETE").write_bytes(b"offline")
        self.check(site, session, "incomplete", controls.INVALID, anchor=anchor)

    def test_mixed_and_incomplete_effect_history(self):
        for fault in ("mixed", "torn"):
            site = self.base / fault
            self.site.commission(site, "v2")
            session = self.site.session(site)
            anchor = self.site.run_ok("status", "--root", site)["anchor"]
            if fault == "mixed":
                (site / "ledger/journal.fssj").write_bytes(b"")
            else:
                (site / "effects/journal.fssj").write_bytes(b"x")
            self.check(site, session, fault, controls.INVALID, anchor=anchor)

    def test_no_invented_anchor(self):
        for case in ("missing", "unrecognized", "damaged"):
            site = self.base / case
            if case != "missing":
                self.site.commission(site, "v2")
                damaged = ("LAYOUT" if case == "unrecognized"
                           else "ledger/epochs/0000000000000000.fssj")
                (site / damaged).write_bytes(b"unsupported")
            before = controls.fingerprint(site)
            tool = {"operation_id": OP}
            error = ("ERR-CLI-RUNTIME-FAILURE-001" if case == "damaged"
                     else "ERR-DOCTOR-NOT-A-DEPLOYMENT-001")
            for cli in (True, False):
                with self.subTest(case=case, cli=cli):
                    cmd = [self.site.fss, *argv("cancel", tool)] if cli else [self.site.mcp]
                    cmd.extend(["--root", site, "--principal", controls.PRINCIPAL])
                    proc = subprocess.run(cmd, capture_output=True, timeout=20, check=False,
                                          input=None if cli else controls.tool_request("cancel", tool))
                    self.assertNotIn(os.fsencode(site), proc.stdout + proc.stderr)
                    self.assertEqual(before, controls.fingerprint(site))
                    self.assertEqual(site.exists(), case != "missing")
                    if not cli and case == "missing":
                        # The server cannot bind a non-existent root.
                        self.assertEqual(proc.returncode, 2)
                        self.assertFalse(proc.stdout)
                        self.assertIn(b"existing directory", proc.stderr)
                        continue
                    if cli:
                        self.assertEqual(proc.returncode, 1 if case == "damaged" else 4)
                        answer = controls.parse_strict_json(proc.stdout.decode())
                    else:
                        self.assertEqual(proc.returncode, 0)
                        reply = controls.parse_strict_json(proc.stdout.decode().splitlines()[-1])
                        self.assertTrue(reply["result"]["isError"])
                        answer = controls.parse_strict_json(reply["result"]["content"][0]["text"])
                    self.assertEqual(answer["schema"], "fss.cli_diagnostic.v1")
                    self.assertEqual(answer["error_id"], error)
                    self.assertFalse(answer["effect_started"])
                    self.assertFalse(answer["retryable"])
                    self.assertNotIn("inputAnchor", answer)


if __name__ == "__main__":
    unittest.main()
