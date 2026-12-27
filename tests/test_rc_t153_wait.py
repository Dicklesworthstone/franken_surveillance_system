"""RC-T153. Run with FSS_BIN pointing at the installed CLI beside its MCP binary."""

import contextlib
import fcntl
import importlib
import json
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import test_rc_t152_plan as controls

OPERATION = "operation:nonexistent:9999"
UNAVAILABLE = "ERR-OP-RECEIPT-UNAVAILABLE-001"
WAIT = "AOP-009"


def wait_row(name, key, field):
    registry = controls.ROOT / "architecture" / name
    rows = controls.parse_strict_json(registry.read_text())[key]
    row, = [row for row in rows if row[field] == WAIT]
    return row


class WaitAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        controls.PlanAdmission.setUpClass()
        cls.site = controls.PlanAdmission()
        cls.crosswalk = wait_row("operation_crosswalk.json", "crosswalk", "operation_id")
        cls.operation = wait_row("agent_operations.json", "operations", "id")
        errors = controls.ROOT / "registries" / "ERRORS.md"
        checker = importlib.import_module("operation_crosswalk_checker")
        all_errors, retired = checker.parse_error_registry(errors)
        cls.active = all_errors - retired
        cls.error_registry = controls.digest(errors.read_bytes())
        basis = importlib.import_module("agent_hydration_profile_checker").REFERENCE
        cls.expected_basis = {
            "schema": "fss.agent_contract_basis.v1", "semanticProtocol": "fss/1",
            "schemaCatalogDigest": basis["schema"], "ontologyGenerationId": "ontology:reference:v1",
            "operationRegistryDigest": basis["operation"], "viewRegistryDigest": basis["view"],
            "capabilityRegistryDigest": basis["capability"], "errorRegistryDigest": basis["error"],
            "costRegistryDigest": basis["cost"], "producerReleaseId": "fss:release:v1",
            "acceptedNightly": None,
        }

    def observe(self, root, case, mount, transport, held):
        cli = transport == "cli"
        command = ([self.site.fss, "wait", f"--operation={OPERATION}", "--deadline-ms=50", "--json"]
                   if cli else [self.site.mcp])
        command.extend(["--root", root, "--principal", controls.PRINCIPAL])
        if mount == "ro":
            command = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--", *command]
        request = None if cli else controls.tool_request(
            "wait", {"operation_id": OPERATION, "deadline_ms": 50})
        before = controls.fingerprint(root)
        started = time.monotonic_ns()
        proc = subprocess.run(command, input=request, capture_output=True, timeout=20, check=False)
        elapsed = time.monotonic_ns() - started
        after = controls.fingerprint(root)
        self.assertFalse(proc.stderr)
        self.assertNotIn(str(root).encode(), proc.stdout)
        if cli:
            reply = controls.parse_strict_json(proc.stdout.decode())
        else:
            frames = [controls.parse_strict_json(line) for line in proc.stdout.decode().splitlines()]
            self.assertEqual([f["id"] for f in frames], [1, 2])
            result = frames[1]["result"]
            self.assertTrue(result["isError"])
            content, = result["content"]
            reply = controls.parse_strict_json(content["text"])
        # Preserve the entire unnormalized synthetic answer before comparing anything.
        print(json.dumps({
            "case": case, "mount": mount, "transport": transport, "effects_lock_held": held,
            "programs": self.site.programs, "operation": controls.commitment(self.operation),
            "crosswalk": controls.commitment(self.crosswalk), "errors": self.error_registry,
            "elapsed_ns": elapsed, "attempts": 1, "exit": proc.returncode, "bytes": len(proc.stdout),
            "stdout": controls.digest(proc.stdout), "before": controls.commitment(before),
            "after": controls.commitment(after), "answer": reply,
        }, sort_keys=True), flush=True)
        self.assertEqual(before, after)
        self.assertEqual(proc.returncode, 5 if cli else 0)
        self.site.validator.validate(self.site.schema, reply, self.site.schema_name)
        self.assertEqual(reply["contractBasis"], self.expected_basis)
        self.assertEqual(reply["operationId"], WAIT)
        self.assertEqual(reply["outcome"], "refused")
        self.assertEqual(reply["epistemicState"], "unknown")
        self.assertIsNone(reply["payload"])
        self.assertEqual(reply["payloadSchema"], "fss.operation_receipt.v1")
        self.assertFalse(reply["executionBoundary"]["possiblyOccurred"])
        self.assertEqual(reply["safeRetry"], "no")
        self.assertEqual(reply["errorId"], UNAVAILABLE)
        self.assertIn(reply["errorId"], self.active)
        self.assertIn(reply["errorId"], self.crosswalk["error_identities"])
        self.assertIn("EXIT-AGENT-REFUSED-005", self.crosswalk["exit_identities"])
        self.assertEqual(reply["recoveryClass"], "operator_action_required")
        self.assertIn(reply["recoveryClass"], self.operation["retryClasses"])
        self.assertIn("do not resend", " ".join(reply["degradation"]).lower())
        return reply

    def test_unknown_receipt_preserves_uncertainty_and_all_existing_bytes(self):
        for layout, profile in [
            ("v1", "reference-local-with-agent-v1"),
            ("v2", "reference-native-with-agent-v2"),
        ]:
            with tempfile.TemporaryDirectory(prefix="rc-t153-") as folder:
                source, restored = Path(folder) / "source", Path(folder) / "history"
                self.site.commission(source, layout)
                self.site.session(source)
                self.site.restore(source, restored, profile)
                for root in [source, restored]:
                    baseline = None
                    for held in [False, True]:
                        with contextlib.ExitStack() as stack:
                            if held:
                                lock = stack.enter_context((root / "effects/journal.fssj").open("rb"))
                                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            for mount in ["rw", "ro"]:
                                for transport in ["cli", "mcp"]:
                                    case = f"{layout}-{root.name}"
                                    with self.subTest(case=case, mount=mount, transport=transport, held=held):
                                        reply = self.observe(root, case, mount, transport, held)
                                        if baseline is None:
                                            baseline = reply
                                        self.assertEqual(baseline, reply)


if __name__ == "__main__":
    unittest.main()
