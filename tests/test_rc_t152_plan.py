"""Installed AOP-007 admission, offline. Set FSS_BIN to an installed fss beside fss-mcp.

Use Linux bwrap for the read-only mount controls. No camera is contacted, and no
approval for preparing or dispatching an alert is supplied.
"""

import fcntl
import hashlib
import importlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
validation = importlib.import_module("json_instance_validate")
parse_strict_json = validation.parse_strict_json

PRINCIPAL = "principal:rc-t152"
PLAN = "plan:unpublished"
DEADLINE = str(2**127 - 1)
EXPECTED = "sha256:" + hashlib.sha256(b"unrelated mission").hexdigest()
ZERO = "sha256:" + "0" * 64
MISSING = "ERR-EVIDENCE-MISSING-001"
INVALID = "ERR-AGENT-SESSION-STORE-INVALID-001"
PRECONDITION = "ERR-OP-PRECONDITION-FAILED-001"
LOCKED = "ERR-AGENT-SESSION-STORE-LOCKED-001"
READ_ONLY = "ERR-OP-EXECUTION-FAILED-001"
WRITER_BUSY = "ERR-OP-EXECUTION-FAILED-001"
UNKNOWN = "ERR-AGENT-SESSION-NOT-FOUND-001"
COMMANDS = {
    "close": (["--close", PLAN], {"intent": "close"}, PRECONDITION),
    "bind": (["--mission-bind", PLAN, "--mission-deadline-ns", DEADLINE],
             {"intent": "mission-bind", "decision_deadline_ns": DEADLINE}, MISSING),
    "assess": (["--mission-assess", PLAN, "--expected-mission", EXPECTED],
               {"intent": "mission-assess", "expected_mission": EXPECTED}, MISSING),
    "zero": (["--mission-assess", PLAN, "--expected-mission", ZERO],
             {"intent": "mission-assess", "expected_mission": ZERO}, PRECONDITION),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(site):
    """Keep physical identities as well as bytes, including empty directories."""
    items = {}
    for child in sorted(site.rglob("*")):
        if child.is_symlink():
            raise AssertionError("unexpected linked fixture")
        info = child.stat()
        items[child.relative_to(site).as_posix()] = [
            info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            digest(child.read_bytes()) if child.is_file() else None,
        ]
    return items


def commitment(value):
    return digest(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def mcp_request(session, action):
    return tool_request("plan", {**action, "session": session, "plan": PLAN})


def tool_request(name, arguments):
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "rc-t152", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": name, "arguments": arguments}},
    ]
    return "".join(json.dumps(f) + "\n" for f in frames).encode()


class PlanAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fss = Path(os.environ["FSS_BIN"]).resolve(strict=True)
        cls.mcp = cls.fss.with_name("fss-mcp")
        cls.programs = {p.name: digest(p.read_bytes()) for p in (cls.fss, cls.mcp)}
        cls.validator = validation.InstanceValidator(ROOT / "schemas")
        cls.schema_name = "agent_response_envelope.v1.json"
        cls.schema = parse_strict_json((ROOT / "schemas" / cls.schema_name).read_text())

    def run_ok(self, *args):
        result = subprocess.run([self.fss, *args, "--json"], capture_output=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, args[:2])
        return parse_strict_json(result.stdout.decode())

    def commission(self, site, layout):
        if layout == "v1":
            picture = ROOT / "crates/fss-codec-mjpeg/tests/fixtures/rtp_jpeg/420_32x24_q75_rst0.jpg"
            result = self.run_ok(
                "media", "import", "--input", picture, "--media-format", "mjpeg",
                "--root", site, "--site", "site:rc-t152", "--stream", "stream:recorded",
                "--sensor", "sensor:recorded", "--receive-time-ns", "110000000000",
                "--capture-start-ns", "100000000000", "--capture-uncertainty-ns", "1000000",
                "--assumed-fps", "8",
            )
            self.assertEqual(result["input_sha256"], "sha256:" + digest(picture.read_bytes()))
            self.assertTrue((site / "ledger/journal.fssj").is_file())
        else:
            self.run_ok("quickstart", "rtsp://127.0.0.1:9/offline", "--root", site,
                        "--site", "site:rc-t152", "--no-model")
            self.assertFalse((site / "ledger/journal.fssj").exists())
            self.assertTrue((site / "ledger/epochs/0000000000000000.fssj").is_file())

    def session(self, site, mission="Review fixture"):
        return self.run_ok("session", "open", "--root", site, "--principal", PRINCIPAL,
                           "--mission-text", mission, "--objective", "Retain uncertainty",
                           "--budget-tokens", "100000")["sessionId"]

    def restore(self, source, destination, expected_profile):
        prior = fingerprint(source)
        bundle = destination.with_suffix(".bundle")
        flags = ["--allow-originals", "--bundle", bundle]
        plan = self.run_ok("backup", "plan", "--root", source, *flags)
        self.assertEqual(plan["profile"], expected_profile)
        pin = plan["manifest_digest"]
        self.run_ok("backup", "create", "--root", source, *flags, "--approve", pin)
        restored = self.run_ok("backup", "restore", "--root", destination, *flags, "--expect", pin)
        self.assertEqual(restored["status"], "restored")
        self.assertEqual(fingerprint(source), prior)

    def observe(self, site, session, name, case, mount, transport, expected, anchor, principal):
        cli, action, _ = COMMANDS[name]
        args = []
        if transport == "cli":
            args = [self.fss, "plan", "--session", session, *cli, "--json"]
            request = None
        else:
            args = [self.mcp]
            request = mcp_request(session, action)
        args += ["--root", site, "--principal", principal]
        if mount == "ro":
            args = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--", *args]
        before = fingerprint(site)
        start = time.monotonic_ns()
        # The tester selects the installed pair. Session data only populates argv or stdin.
        proc = subprocess.run(args, input=request, capture_output=True, timeout=30, check=False)
        elapsed = time.monotonic_ns() - start
        after = fingerprint(site)
        self.assertFalse(proc.stderr, "unexpected diagnostic")
        if transport == "cli":
            self.assertEqual(proc.returncode, 5)
            answer = parse_strict_json(proc.stdout.decode())
        else:
            self.assertEqual(proc.returncode, 0)
            replies = [parse_strict_json(line) for line in proc.stdout.decode().splitlines()]
            self.assertEqual([r["id"] for r in replies], [1, 2])
            result = replies[1]["result"]
            self.assertTrue(result["isError"])
            self.assertEqual(len(result["content"]), 1)
            answer = parse_strict_json(result["content"][0]["text"])
        changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
        self.assertLessEqual(changed, {"agent/sessions/ROOT", "agent/sessions/journal.fssj"})
        leak = os.fsencode(site) in proc.stdout or b"ledger/journal.fssj" in proc.stdout
        print(json.dumps({
            "case": case, "intent": name, "transport": transport, "mount": mount,
            "expected": expected, "observed": answer.get("errorId"),
            "anchor": anchor["state_root"], "exit": proc.returncode,
            "elapsed_ns": elapsed, "bytes": len(proc.stdout), "attempts": 1,
            "output": digest(proc.stdout), "path_disclosed": leak,
            "before": commitment(before), "after": commitment(after),
            "clock_changed": bool(changed), "programs": self.programs,
        }, sort_keys=True), flush=True)
        self.assertEqual(answer["errorId"], expected)
        self.assertFalse(leak)
        self.validator.validate(self.schema, answer, self.schema_name)
        self.assertEqual(answer["outcome"], "refused")
        self.assertIsNone(answer["payload"])
        self.assertEqual(answer["inputAnchor"]["authorityRoot"], anchor["state_root"])
        self.assertEqual(answer["inputAnchor"]["capsuleSequence"], anchor["commit_sequence"])
        self.assertEqual(answer["proofPointers"], [anchor["state_root"]])
        deployment_busy = "-held-" in case and not case.endswith("agent/sessions/LOCK")
        if mount == "ro" or expected in {INVALID, LOCKED, UNKNOWN} or name == "zero" or deployment_busy:
            self.assertFalse(changed)
        if expected in {INVALID, READ_ONLY} and not deployment_busy:
            self.assertEqual(answer["safeRetry"], "no")
        if expected == LOCKED or deployment_busy:
            self.assertEqual(answer["recoveryClass"], "backoff")
        if deployment_busy:
            self.assertIn("deployment writer", " ".join(answer["degradation"]))
        if "historical" in case:
            self.assertIn("agent-inspect", " ".join(answer["degradation"]))
        if "incomplete" in case:
            self.assertIn("offline", " ".join(answer["degradation"]))
            self.assertIn("doctor", " ".join(answer["degradation"]))
        return answer

    def compare(self, site, session, case, override=None, mounts=("rw",), principal=PRINCIPAL,
                anchor=None):
        if anchor is None:
            anchor = self.run_ok("status", "--root", site)["anchor"]
        for mount in mounts:
            for name, (_, _, missing) in COMMANDS.items():
                expected = override or (READ_ONLY if mount == "ro" and name != "zero" else missing)
                # A malformed digest is rejected before opening a session writer.
                if name == "zero" and (override == UNKNOWN or case.endswith("agent/sessions/LOCK")):
                    expected = PRECONDITION
                pair = []
                for transport in ("cli", "mcp"):
                    with self.subTest(case=case, mount=mount, intent=name, transport=transport):
                        pair.append(self.observe(site, session, name, case, mount,
                                                 transport, expected, anchor, principal))
                if len(pair) == 2:
                    self.assertTrue(pair[0] == pair[1], "transport envelopes differ")

    def test_original_relocated_and_restored(self):
        for layout, core, history in [
            ("v1", "reference-core-local-v1", "reference-local-with-agent-v1"),
            ("v2", "reference-native-v2", "reference-native-with-agent-v2"),
        ]:
            with tempfile.TemporaryDirectory(prefix="rc-t152-") as directory:
                base = Path(directory)
                site, restored, inherited = base / "site", base / "fresh", base / "history"
                self.commission(site, layout)
                self.restore(site, restored, core)
                fresh = self.session(restored)
                session = self.session(site)
                self.restore(site, inherited, history)
                for root, identity, kind, error in [
                    (site, session, "source", None),
                    (restored, fresh, "fresh", None),
                    (inherited, session, "historical", INVALID),
                ]:
                    for location in ("original", "relocated"):
                        if location == "relocated":
                            root = root.rename(root.with_suffix(".moved"))
                        self.compare(root, identity, f"{layout}-{kind}-{location}",
                                     error, ("rw", "ro"))

    def test_installed_plan_help_names_real_commands(self):
        result = subprocess.run([self.fss, "plan", "--help"], capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0)
        help_text = result.stdout.decode()
        for flag in ("--mission-bind", "--mission-deadline-ns", "--mission-assess",
                     "--expected-mission", "--close"):
            self.assertIn(flag, help_text)
        self.assertNotIn("--mission-contract", help_text)

    def test_revoked_session_and_incomplete_recovery(self):
        for layout in ("v1", "v2"):
            with tempfile.TemporaryDirectory(prefix="rc-t152-") as directory:
                site = Path(directory) / "temp"
                self.commission(site, layout)
                session = self.session(site)
                command = ["cancel", "--root", site, "--principal", PRINCIPAL, "--session", session]
                preview = self.run_ok(*command)
                prefix = "session-cancellation-approval:"
                approval, = [p.removeprefix(prefix) for p in preview["proofPointers"]
                             if p.startswith(prefix)]
                args = [*command, "--approve", approval]
                revoked = self.run_ok(*args)
                self.assertEqual(revoked["outcome"], "ok")
                before = fingerprint(site)
                self.compare(site, session, f"{layout}-revoked", UNKNOWN)
                self.assertEqual(self.run_ok(*args)["proofPointers"], revoked["proofPointers"])
                self.assertEqual(fingerprint(site), before)
                # Recovery takes precedence even with a fresh, active session.
                fresh = self.session(site, "Review incomplete recovery")
                self.assertNotEqual(fresh, session)
                # status itself correctly refuses a deployment with an incomplete restore.
                anchor = self.run_ok("status", "--root", site)["anchor"]
                (site / "RESTORE_INCOMPLETE").write_bytes(b"incomplete")
                self.compare(site, fresh, f"{layout}-incomplete", INVALID, ("rw", "ro"), anchor=anchor)

    def test_contention_and_foreign_session(self):
        for layout, locks in [("v1", ["objects/LOCK", "objects/spool/LOCK", "ledger/journal.fssj"]),
                              ("v2", ["LOCK", "ledger/LOCK"])]:
            with tempfile.TemporaryDirectory(prefix="rc-t152-") as directory:
                site = Path(directory) / "temp"
                self.commission(site, layout)
                session = self.session(site)
                for path in [*locks, "effects/journal.fssj", "agent/sessions/LOCK"]:
                    with (site / path).open("rb") as held:
                        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        error = LOCKED if path == "agent/sessions/LOCK" else WRITER_BUSY
                        self.compare(site, session, f"{layout}-held-{path}", error)
                self.compare(site, session, f"{layout}-foreign", UNKNOWN, principal="principal:foreign")
                self.compare(site, "session:missing", f"{layout}-missing", UNKNOWN)


if __name__ == "__main__":
    unittest.main()
