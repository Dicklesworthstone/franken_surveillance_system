"""RC-T176 and RC-T177 exercise an installed fss against offline registered schemas.

Run FSS_BIN=/path/to/fss python3 -B -m unittest tests.test_rc_t177_site_diagnostics
with FSS_RC_T177_TRACE=1 to retain one JSON line per process. Only a declined
loopback inventory is ever passed to site run. No daemon or live peer is needed.
"""
import hashlib
import importlib
import json
import os
from pathlib import Path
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
            self.invoke(action, args, DAEMON, "ERR-DAEMON-OFFLINE-001", stage=action,
                        effect_status=status, control_evidence={})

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
