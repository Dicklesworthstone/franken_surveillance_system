"""RC-T176 through RC-T179 exercise the installed site and daemon programs.

Run FSS_BIN=/path/to/fss python3 -B -m unittest tests.test_rc_t177_site_diagnostics
with FSS_RC_T177_TRACE=1 to retain one JSON line per process. Only a declined
loopback inventory is ever passed to site run. No running daemon or live peer is needed.
"""
import hashlib
import importlib
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
wire = importlib.import_module("json_instance_validate")
PLANNING = "fss.site_diagnostic.v1"
DAEMON = "fss.site_daemon_diagnostic.v1"
POLICY = "fss.site_policy_diagnostic.v1"
INVENTORY = ROOT / "fixtures/site/manifest.v1.json"


def check_offline_read(test, reason):
    guidance, separator, example = reason.partition("Read retained status with ")
    test.assertTrue(separator)
    test.assertIn("fss site run --help", guidance)
    test.assertIn("reviewed --manifest", guidance)
    test.assertIn("absolute", guidance)
    test.assertNotIn("fss site run --root", reason)
    test.assertEqual(shlex.split(example), ["fss", "status", "--root", "<DEPLOYMENT_ROOT>", "--json"])


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class SiteDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = Path(os.environ["FSS_BIN"]).resolve(strict=True)
        cls.build = digest(cls.binary.read_bytes())
        cls.validator = wire.InstanceValidator(ROOT / "schemas")

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="fss177-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.deployment = self.directory / "private-deployment"
        self.bad = self.directory / "bad-input.json"
        self.bad.write_bytes(b"{}")

    def invoke(self, verb, args, expected, error, **fields):
        before = time.monotonic_ns()
        result = subprocess.run([self.binary, "site", verb, *args, "--json"],
                                capture_output=True, check=False, timeout=15)
        elapsed = time.monotonic_ns() - before
        code = 1 if fields.get("stage") in ("status", "stop") else 2
        self.assertFalse(self.deployment.exists())
        self.assertEqual(result.returncode, code)
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), 16384)
        for canary in (str(self.directory), "private-deployment", "127.0.0.1",
                       "camera-10.example", "/live/main", "bad-input.json"):
            self.assertNotIn(canary.encode(), result.stdout)
        reply = wire.parse_strict_json(result.stdout.decode())
        self.assertEqual(reply["schema"], expected)
        self.assertEqual(reply["exit_code"], code)
        self.assertEqual(reply["error_id"], error)
        for key, value in fields.items():
            self.assertEqual(reply[key], value)
        name = expected.removeprefix("fss.") + ".json"
        raw = (ROOT / "schemas" / name).read_bytes()
        schema = wire.parse_strict_json(raw.decode())
        self.validator.validate(schema, reply, name)
        wrong = [dict(reply, command="site other"), dict(reply, extra=True),
                 dict(reply, exit_code=3 - code), dict(reply, exit_id="EXIT-SUCCESS"),
                 {k: v for k, v in reply.items() if k != "reason"}]
        if expected == DAEMON:
            status = "not_attempted" if reply["effect_status"] == "indeterminate" else "indeterminate"
            wrong.extend([dict(reply, effect_status=status), dict(reply, effect_started=False),
                          dict(reply, control_evidence={"verified_disposition": {}})])
        else:
            wrong.append(dict(reply, effect_started=True))
        if expected == POLICY:
            wrong.extend([dict(reply, cited_constraints=["x", "x"]),
                          dict(reply, cited_constraints=["/private"]),
                          dict(reply, cited_constraints=[str(n) for n in range(17)])])
        for changed in wrong:
            with self.assertRaises(wire.JsonInstanceValidationError):
                self.validator.validate(schema, changed, name)
        if os.environ.get("FSS_RC_T177_TRACE") == "1":
            print(json.dumps({
                "case": self._testMethodName, "verb": verb, "build": self.build,
                "inputs": [digest(arg.read_bytes()) for arg in args
                           if isinstance(arg, Path) and arg.is_file()],
                "schema": expected, "schema_sha256": digest(raw),
                "error": error, "code": code, "fields": fields,
                "bytes": len(result.stdout), "reply": digest(result.stdout),
                "rejected": len(wrong), "elapsed_ns": elapsed, "deployment_created": False,
            }, sort_keys=True))
        return reply

    def test_declined_later_source_cannot_start_either_manifest_generation(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.setblocking(False)
            manifest = wire.parse_strict_json(INVENTORY.read_text())
            for index, row in enumerate(manifest["sources"]):
                row["peer"] = row["authority"] = f"127.0.0.1:{listener.getsockname()[1]}"
                row["presentation"] = f"/live/main/{index}"
            manifest["sources"][-1]["retain_originals"] = False
            for version in ("fss.site_camera_manifest.v1", "fss.site_manifest.v2"):
                manifest["schema"] = version
                path = self.directory / "inventory.json"
                path.write_text(json.dumps(manifest))
                if version == "fss.site_camera_manifest.v1":
                    self.validate_inventory(path)
                else:
                    self.invoke("validate", ["--manifest", path], DAEMON,
                                "ERR-DAEMON-MANIFEST-INVALID-001", command="site validate",
                                stage="manifest", effect_status="not_attempted", control_evidence={})
                reply = self.invoke("run", ["--manifest", path, "--root", self.deployment,
                                            "--once-ticks", "1"], DAEMON,
                                    "ERR-DAEMON-MANIFEST-INVALID-001", stage="manifest",
                                    effect_status="not_attempted", control_evidence={})
                self.assertIn("retain_originals", reply["reason"])
                with self.assertRaises(BlockingIOError):
                    listener.accept()

    def validate_inventory(self, path, *, unified=False, cameras=False):
        before = time.monotonic_ns()
        result = subprocess.run([self.binary, "site", "validate", "--manifest", path, "--json"],
                                capture_output=True, timeout=15, check=True)
        elapsed = time.monotonic_ns() - before
        self.assertEqual(result.stderr, b"")
        reply = wire.parse_strict_json(result.stdout.decode())
        expected = "fss.site_validation.v2" if unified else "fss.site_validation.v1"
        self.assertEqual(reply["schema"], expected)
        name = expected.removeprefix("fss.") + ".json"
        raw = (ROOT / "schemas" / name).read_bytes()
        schema = wire.parse_strict_json(raw.decode())
        self.validator.validate(schema, reply, name)
        self.assertEqual(reply["source_count"], 1 if cameras else 2)
        self.assertEqual(reply["source_count"], len(reply["sources"]))
        for key in ("device_contacted", "credentials_read", "rights_verdict_verified", "capture_authorized"):
            self.assertIs(reply[key], False)
        altered = [dict(reply, capture_authorized=True), dict(reply, source_count=0),
                   dict(reply, private_path="extra")]
        if unified:
            self.assertIs(reply["daemon_only_cameras"], cameras)
            self.assertIs(reply["onboarding_manifest_digest"] is None, cameras)
            primary = "daemon_manifest_digest" if cameras else "onboarding_manifest_digest"
            self.assertEqual(reply["manifest_digest"], reply[primary])
            self.assertEqual(reply["sources"][0]["kind"], "synthetic" if cameras else "rtsp")
            self.assertEqual(reply["sources"][0]["stream_role"], "not_declared" if cameras else "main")
            altered.extend([dict(reply, daemon_only_cameras=not cameras),
                            dict(reply, schema="fss.site_validation.v1"),
                            {k: v for k, v in reply.items() if k != "daemon_manifest_digest"}])
        else:
            altered.append(dict(reply, daemon_manifest_digest=reply["manifest_digest"]))
        for modified in altered:
            with self.assertRaises(wire.JsonInstanceValidationError):
                self.validator.validate(schema, modified, name)
        self.assertFalse(self.deployment.exists())
        if os.environ.get("FSS_RC_T177_TRACE") == "1":
            print(json.dumps({
                "case": self._testMethodName, "verb": "validate", "build": self.build,
                "inputs": [digest(path.read_bytes())], "schema": expected, "schema_sha256": digest(raw),
                "code": 0, "bytes": len(result.stdout), "reply": digest(result.stdout),
                "rejected": len(altered), "elapsed_ns": elapsed, "deployment_created": False,
            }, sort_keys=True))
        return result.stdout

    def test_validation_never_invents_an_onboarding_projection(self):
        inventory = wire.parse_strict_json(INVENTORY.read_text())
        unified = dict(inventory, schema="fss.site_manifest.v2")
        cameras = dict(unified, cameras=[{"sensor_id": "sensor:test", "adapter": "synthetic",
                                         "endpoint": "synthetic://test"}])
        del cameras["sources"]
        path = self.directory / "inventory.json"
        for item in (inventory, unified, cameras):
            path.write_text(json.dumps(item))
            flags = {"unified": item is not inventory, "cameras": item is cameras}
            self.assertEqual(self.validate_inventory(path, **flags), self.validate_inventory(path, **flags))
        for item in (dict(unified, cameras=cameras["cameras"]),
                     {k: v for k, v in unified.items() if k != "sources"}):
            path.write_text(json.dumps(item))
            self.invoke("validate", ["--manifest", path], PLANNING, "ERR-SITE-SCHEMA-001",
                        command="site", device_contacted=False, credentials_read=False, effect_started=False)

    def test_daemon_phase_and_effect_uncertainty(self):
        args = ["--root", self.deployment]
        self.invoke("run", [*args, "--manifest", self.bad, "--once-ticks", "1"], DAEMON,
                    "ERR-DAEMON-MANIFEST-INVALID-001", stage="manifest",
                    effect_status="not_attempted", control_evidence={})
        for action, status in (("status", "not_attempted"), ("stop", "indeterminate")):
            reply = self.invoke(action, args, DAEMON, "ERR-DAEMON-OFFLINE-001", stage=action,
                                effect_status=status, control_evidence={})
            if action == "status":
                check_offline_read(self, reply["reason"])
            else:
                self.assertNotIn("Read retained status with ", reply["reason"])

    def test_policy_constraints_and_planning_controls(self):
        source = ["--manifest", INVENTORY]
        checks = [*source, "--leases", self.bad, "--keyring", self.bad, "--now-unix-ns", "3"]
        self.invoke("check-rights", [*checks, "--context", "collect"], POLICY,
                    "ERR-SITE-RIGHTS-SCHEMA-001", command="site check-rights", cited_constraints=[])
        self.invoke("check-retrieval", [*checks, "--request", self.bad], POLICY,
                    "ERR-RECORDER-REQUEST-001", command="site check-retrieval", cited_constraints=[])
        self.invoke("check-payment", [*source, "--attestations", self.bad, "--now-unix-ns", "3"],
                    PLANNING, "ERR-SITE-PAYMENT-SCHEMA-001", command="site")
        self.invoke("check-clock", [*source, "--probes", self.bad, "--max-uncertainty-ns", "1"],
                    PLANNING, "ERR-SITE-SCHEMA-001", command="site")
        self.invoke("plan", [*source, "--probes", self.bad, "--archive-root", self.directory / "archive",
                             "--pins-root", self.directory / "pins", "--epoch", "1",
                             "--stop-after-pictures", "2"], PLANNING, "ERR-SITE-SCHEMA-001",
                    command="site")
        self.assertEqual(list(self.directory.iterdir()), [self.bad])


class StandaloneDiagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        main = Path(os.environ["FSS_BIN"]).resolve(strict=True)
        cls.main = main
        cls.binary = main.with_name("fss-daemon" + main.suffix)
        cls.build = digest(cls.binary.read_bytes())
        cls.validator = wire.InstanceValidator(ROOT / "schemas")

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="fss179-")
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.root = self.directory / "private-deployment"

    def refusal(self, verb, args, expected, *, code=1, first=False):
        argv = ["--json", *args] if first else [*args, "--json"]
        before = time.monotonic_ns()
        result = subprocess.run([self.binary, verb, *argv], cwd=self.directory, timeout=15,
                                capture_output=True, stdin=subprocess.DEVNULL, check=False)
        elapsed = time.monotonic_ns() - before
        self.assertEqual(result.returncode, code)
        self.assertEqual(result.stderr, b"")
        self.assertFalse(self.root.exists())
        self.assertLessEqual(len(result.stdout), 2048)
        for private in (str(self.directory), "private-deployment", "private-camera",
                        "127.0.0.1", "/live/main", "inventory.json", "private-argument"):
            self.assertNotIn(private.encode(), result.stdout)
        doc = wire.parse_strict_json(result.stdout.decode("utf-8"))
        self.assertEqual(doc["error_id"], expected)
        self.assertEqual(doc["schema"], "fss.daemon_error.v1")
        name = "daemon_error.v1.json"
        raw = (ROOT / "schemas" / name).read_bytes()
        schema = wire.parse_strict_json(raw.decode("utf-8"))
        self.validator.validate(schema, doc, name)
        wrong = [dict(doc, schema=DAEMON), dict(doc, permission=True), dict(doc, error_id=""),
                 dict(doc, reason=""), dict(doc, reason="x" * 513),
                 dict(doc, control_evidence={}), dict(doc, error_id="private-argument"),
                 dict(doc, control_evidence={"verified_disposition": {}}),
                 dict(doc, control_evidence={"indeterminate_operation": "op:unknown"}),
                 dict(doc, control_evidence={"cause_id": "ERR-DAEMON-IO-001"}),
                 {k: v for k, v in doc.items() if k != "error_id"}]
        for changed in wrong:
            with self.assertRaises(wire.JsonInstanceValidationError):
                self.validator.validate(schema, changed, name)
        if os.environ.get("FSS_RC_T177_TRACE") == "1":
            print(json.dumps({
                "case": self._testMethodName, "verb": verb if code == 1 else "unknown",
                "json_first": first, "bytes": len(result.stdout), "build": self.build,
                "schema": doc["schema"], "schema_sha256": digest(raw), "error": expected,
                "code": code, "reply": digest(result.stdout), "rejected": len(wrong),
                "elapsed_ns": elapsed, "deployment_created": False,
            }, sort_keys=True))
        return doc

    def test_offline_paths_with_both_flag_orders(self):
        for command in ("status", "stop"):
            for first in (False, True):
                reply = self.refusal(command, ["--root", self.root], "ERR-DAEMON-OFFLINE-001",
                                     first=first)
                self.assertIn("confirm", reply["reason"])
                if command == "status":
                    check_offline_read(self, reply["reason"])
                else:
                    self.assertNotIn("Read retained status with ", reply["reason"])
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_private_human_guidance_and_success_aliases(self):
        def invoke(code, *args):
            result = subprocess.run([self.binary, *args], cwd=self.directory, timeout=15,
                                    capture_output=True, stdin=subprocess.DEVNULL, check=False)
            self.assertEqual(result.returncode, code)
            self.assertNotIn(str(self.directory).encode(), result.stdout + result.stderr)
            self.assertNotIn(b"private-argument", result.stdout + result.stderr)
            if code:
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"ERR-DAEMON-", result.stderr)
            else:
                self.assertEqual(result.stderr, b"")
            return result

        for alias in ("help", "--help", "-h"):
            self.assertIn(b"fss-daemon status", invoke(0, alias).stdout)
        self.assertIn(b"fss-daemon run", invoke(0, "run", "--help").stdout)
        versions = [invoke(0, alias, "--json").stdout for alias in ("version", "--version", "-V")]
        self.assertEqual(len(set(versions)), 1)
        self.assertEqual(wire.parse_strict_json(versions[0].decode())["schema"],
                         "fss.daemon_version.v1")
        invoke(2, "private-argument")
        self.assertIn(b"confirm", invoke(1, "stop", "--root", self.root).stderr)
        self.assertIn(b"--manifest", invoke(1, "run", "--manifest").stderr)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_offline_camera_outbox_and_review_commands(self):
        for verb, args in [
            ("camera-health", ["private-camera"]),
            ("retention-forecast", ["private-camera"]),
            ("notification-outbox", ["--live"]),
        ]:
            self.refusal(verb, [*args, "--root", self.root], "ERR-DAEMON-OFFLINE-001")
        missing = self.directory / "inventory.json"
        for verb, action, option, identity in [
            ("alert", "status", "--operation-id", "op:absent"),
            ("event-review", "show", "--event-id", "event:absent"),
            ("event-holds", "preview", "--event-id", "event:absent"),
        ]:
            self.refusal(verb, [action, "--manifest", missing, option, identity],
                         "ERR-DAEMON-IO-001")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_installed_evidence_contract(self):
        result = subprocess.run([self.main, "capabilities", "--json", "--schema-bundle"],
                                cwd=self.directory, timeout=30, capture_output=True, check=True)
        self.assertEqual(result.stderr, b"")
        resources = wire.parse_strict_json(result.stdout.decode())["resources"]
        for name in ("daemon_error.v1.json", "site_daemon_diagnostic.v1.json"):
            raw = (ROOT / "schemas" / name).read_bytes()
            matches = [item for item in resources if item["name"] == name]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["source"].encode(), raw)
            self.assertEqual(matches[0]["digest"], digest(raw))
        name = "daemon_error.v1.json"
        schema = wire.parse_strict_json((ROOT / "schemas" / name).read_text())
        evidence = {
            "indeterminate_operation": "op:uncertain", "cause_id": "ERR-DAEMON-IO-001",
            "shutdown_error_id": "ERR-DAEMON-SHUTDOWN-001",
            "unverified_disposition": {"durable": False, "indeterminate": ["op:uncertain"],
                                       "cancelled_before_execution": ["op:pending"]},
        }
        doc = {"schema": "fss.daemon_error.v1", "error_id": "ERR-EFFECT-INDETERMINATE-001",
               "reason": "Reconcile before retrying.", "control_evidence": evidence}
        self.validator.validate(schema, doc, name)
        for wrong in (dict(evidence, verified_disposition={}), dict(evidence, permission=True),
                      {k: v for k, v in evidence.items() if k != "shutdown_error_id"},
                      dict(evidence, unverified_disposition=dict(evidence["unverified_disposition"],
                                                                 durable=True))):
            with self.assertRaises(wire.JsonInstanceValidationError):
                self.validator.validate(schema, dict(doc, control_evidence=wrong), name)

    def test_grammar_errors_do_not_consume_json_or_open_paths(self):
        bad = "ERR-DAEMON-MANIFEST-INVALID-001"
        cases = [
            ("status", []), ("status", ["--root"]), ("stop", ["--site-id", "--root", self.root]),
            ("run", ["--manifest"]), ("run", ["--manifest", self.root, "--once-ticks", "0"]),
            ("run", ["--manifest", self.root, "--once-ticks", "zero"]),
            ("run", ["--manifest", self.root, "--once-ticks", "+1"]),
            ("run", ["--manifest", self.root, "--tick-ms", "01"]),
            ("run", ["--manifest", self.root, "--tick-ms", "18446744073709551616"]),
            ("run", ["--manifest", self.root, "--manifest", self.root]),
            ("run", ["--manifest", self.root, "--root", ""]),
            ("run", ["--manifest", self.root, "--sentinel-frames"]),
            ("calibration-basis", ["--manifest"]),
            ("run", ["--private-argument"]), ("status", ["--root", self.root, "--root", self.root]),
            ("status", ["--root", self.root, "--site-id", ""]),
            ("stop", ["--root", self.root, "--site-id"]),
            ("control-history", ["--root", self.root]), ("control-history", ["--site-id"]),
            ("status", ["--json", "--root", self.root]),
            ("status", ["--private-argument=private-argument"]),
            ("status", ["--private-argument"]),
        ]
        if os.name == "posix":
            cases.append(("status", [b"private-argument" + bytes([255])]))
        for verb, args in cases:
            with self.subTest(verb=verb, arguments=len(args)):
                self.assertEqual(self.refusal(verb, args, bad, first=True),
                                 self.refusal(verb, args, bad))
        self.refusal("private-argument", [], bad, code=2)
        for flag in ("--passphrase-file", "--vault-dir"):
            for first in (True, False):
                self.refusal("run", ["--manifest", self.root, flag],
                             "ERR-DAEMON-VAULT-001", first=first)
        self.refusal("run", ["--help", "--password=private-argument"], "ERR-DAEMON-VAULT-001")
        self.refusal("run", ["--manifest", self.root], "ERR-DAEMON-IO-001")
        self.refusal("run", ["--manifest", self.root, "--tick-ms", "0"], "ERR-DAEMON-IO-001")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_direct_retention_refusal_before_contact(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.setblocking(False)
            manifest = wire.parse_strict_json(INVENTORY.read_text())
            path = self.directory / "inventory.json"
            for version in ("fss.site_camera_manifest.v1", "fss.site_manifest.v2"):
                manifest["schema"] = version
                for declined in range(2):
                    for index, source in enumerate(manifest["sources"]):
                        source["peer"] = source["authority"] = f"127.0.0.1:{listener.getsockname()[1]}"
                        source["presentation"] = f"/live/main/{index}"
                        source["retain_originals"] = index != declined
                    path.write_text(json.dumps(manifest))
                    doc = self.refusal("run", ["--manifest", path, "--root", self.root, "--once-ticks", "1"],
                                       "ERR-DAEMON-MANIFEST-INVALID-001")
                    self.assertIn("retain_originals", doc["reason"])
                    with self.assertRaises(BlockingIOError):
                        listener.accept()
            self.assertEqual(list(self.directory.iterdir()), [path])
