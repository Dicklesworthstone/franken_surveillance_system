"""RC-T72: Independent offline schema-bundle falsifier from a relocated empty directory.

Copies the installed `fss` binary and standalone `verify_agent_reply.py` into a fresh empty
directory with no checkout, no cache, and no network (`referencing.Registry(retrieve=deny)`).
Proves:
  1. Control: a naive Draft 2020-12 reader indexing declared `$id`s alone FAILS on
     `agent_response_envelope.v1.json` -> `sensor_capsule.v1.json#/$defs/digest` (`.invalid` vs `.dev`).
  2. Shipped closure: `fss capabilities --json --schema-bundle` (order-independent with
     `--schema-bundle --json`) resolves every registered resource and `$ref` edge offline.
  3. Real operations: relocated `fss` runs real operations (`session open`, `orient` brief/pulse/
     epistemic_map, `follow`, `handoff`, `session resume`, `doctor --agent`, plus compact pulse
     and stable refusals) and validates every real envelope + payload against the shipped bundle.
  4. Negative mutations: deleting a child, altering child bytes, substituting a same-basename
     document, mutating an escaped pointer, and tampering with the bundle pin all FAIL closed.
"""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = REPO_ROOT / "scripts" / "verify_agent_reply.py"


def find_fss_binary() -> Path:
    candidates = []
    if "FSS_BIN" in os.environ:
        selected = Path(os.environ["FSS_BIN"])
        if not selected.is_file() or not os.access(selected, os.X_OK):
            raise FileNotFoundError("the requested FSS_BIN is not executable")
        return selected.resolve(strict=True)
    if target_dir := os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(target_dir) / "debug" / "fss")
    candidates.extend([
        Path("/data/cargo-targets/debug/fss"),
        REPO_ROOT / "target" / "debug" / "fss",
        Path("/tmp/fss-verify-mirror/target/debug/fss"),
    ])
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    raise FileNotFoundError(
        "No compiled fss binary found; set FSS_BIN or build `cargo build -p fss-cli --bin fss`"
    )


def load_standalone_verifier(script_path: Path):
    spec = importlib.util.spec_from_file_location("relocated_verify_agent_reply", script_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class RcT72OfflineSchemaBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fss_source = find_fss_binary()
        # Leave space for the commissioned Unix socket in an exported tree.
        cls.tmp = tempfile.TemporaryDirectory(prefix="t72-")
        cls.root = Path(cls.tmp.name)
        cls.bin_dir = cls.root / "bin"
        cls.work_dir = cls.root / "empty_cwd"
        cls.home_dir = cls.root / "home"
        cls.dep_dir = cls.root / "deployment"
        cls.bin_dir.mkdir()
        cls.work_dir.mkdir()
        cls.home_dir.mkdir()

        # Relocate ONLY the compiled binary and standalone verifier script (zero checkout!).
        cls.relocated_fss = cls.bin_dir / "fss"
        shutil.copy2(cls.fss_source, cls.relocated_fss)
        cls.relocated_fss.chmod(0o755)
        cls.relocated_verifier = cls.root / "verify_agent_reply.py"
        shutil.copy2(VERIFY_SCRIPT, cls.relocated_verifier)
        cls.verifier = load_standalone_verifier(cls.relocated_verifier)

        cls.env = {
            "PATH": str(cls.bin_dir),
            "HOME": str(cls.home_dir),
            "TMPDIR": str(cls.root),
            "LANG": "C",
        }

        # Export the offline schema bundle from the relocated empty working directory.
        p1 = cls._run_fss(["capabilities", "--json", "--schema-bundle"])
        if p1.returncode != 0:
            raise AssertionError(f"schema-bundle export failed: {p1.stderr.decode('utf-8', 'replace')}")
        if p1.stderr != b"":
            raise AssertionError(f"unexpected stderr on schema-bundle export: {p1.stderr!r}")
        p2 = cls._run_fss(["capabilities", "--schema-bundle", "--json"])
        if p2.returncode != 0:
            raise AssertionError(f"schema-bundle alt-order export failed: {p2.stderr.decode('utf-8', 'replace')}")
        if p1.stdout != p2.stdout:
            raise AssertionError("flag order changed offline schema-bundle bytes")

        cls.bundle_raw = p1.stdout
        cls.bundle_sha256 = hashlib.sha256(cls.bundle_raw).hexdigest()
        cls.bundle_path = cls.root / "schema-bundle.json"
        cls.bundle_path.write_bytes(cls.bundle_raw)
        cls.bundle_obj = cls.verifier.strict_json(cls.bundle_raw)
        cls.reader = cls.verifier.Reader(cls.bundle_raw, cls.bundle_sha256)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def _run_fss(cls, args, check=False):
        return subprocess.run(
            [str(cls.relocated_fss), *args],
            cwd=str(cls.work_dir),
            env=cls.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
            check=check,
        )

    def test_01_control_naive_id_only_reader_fails_on_cross_host_sensor_pointer(self):
        """Control: indexing declared $id alone fails on .invalid -> .dev sensor_capsule#/$defs/digest."""
        def deny(uri):
            raise NoSuchResource(ref=uri)

        raw_docs = {
            row["name"]: json.loads(row["source"])
            for row in self.bundle_obj["resources"]
        }
        # Index strictly by raw declared `$id` with NO retrieval aliases.
        naive_registry = Registry(retrieve=deny).with_resources(
            (doc["$id"], Resource.from_contents(doc))
            for doc in raw_docs.values()
            if isinstance(doc.get("$id"), str) and doc["$id"].startswith("https://")
        )
        env_doc = raw_docs["agent_response_envelope.v1.json"]
        with self.assertRaises(Exception):
            naive_registry.resolver(env_doc["$id"]).lookup("sensor_capsule.v1.json#/$defs/digest")

        # Now prove the shipped offline bundle resolves that exact pointer offline!
        res_map = {
            name: Resource.from_contents(doc)
            for name, doc in self.reader.catalog.docs.items()
        }
        shipped_registry = Registry(retrieve=deny).with_resources(
            (uri, res_map[name]) for uri, name in self.reader.catalog.bindings.items()
        )
        resolved = shipped_registry.resolver(
            self.reader.catalog.docs["agent_response_envelope.v1.json"]["$id"]
        ).lookup("sensor_capsule.v1.json#/$defs/digest")
        self.assertIsInstance(resolved.contents, dict)
        self.assertEqual(resolved.contents.get("type"), "string")

    def test_02_in_tree_registry_parity(self):
        """Every registered schema in registries/SCHEMAS.md is present with byte-exact digest."""
        registry_bytes = (REPO_ROOT / "registries" / "SCHEMAS.md").read_bytes()
        expected_reg_digest = "sha256:" + hashlib.sha256(registry_bytes).hexdigest()
        self.assertEqual(self.bundle_obj["registryDigest"], expected_reg_digest)
        resources = self.bundle_obj["resources"]
        self.assertGreaterEqual(len(resources), 216)
        names = [r["name"] for r in resources]
        self.assertEqual(names, sorted(names))
        self.assertIn("agent_response_envelope.v1.json", names)
        self.assertIn("agent_response_compact_envelope.v1.json", names)
        self.assertIn("sensor_capsule.v1.json", names)
        self.assertIn("evaluation_field_exposure_report.v2.json", names)
        self.assertIn("evaluation_detectability_delay_report.v2.json", names)

    def test_03_real_relocated_operations_and_refusals_validate_offline(self):
        """Run real fss operations from relocated binary and validate every reply offline."""
        # Bootstrap a real deployment with quickstart (offline, no probe).
        qs = self._run_fss([
            "quickstart", "rtsp://127.0.0.1:8554/front",
            "--root", str(self.dep_dir),
            "--json",
        ])
        self.assertEqual(qs.returncode, 0, qs.stderr.decode("utf-8", "replace"))

        replies_with_payload = []
        refusal_replies = []

        # 1. AOP-003 orient (brief, pulse, epistemic_map)
        for view in ("brief", "pulse", "epistemic_map"):
            proc = self._run_fss(["orient", "--json", "--root", str(self.dep_dir), "--view", view])
            self.assertEqual(proc.returncode, 0, f"orient {view} failed: {proc.stderr.decode()}")
            reply = self.verifier.strict_json(proc.stdout)
            self.assertTrue(self.reader.verify(reply), f"orient {view} missing payload")
            replies_with_payload.append((f"orient:{view}", proc.stdout))

        # 2. AOP-003 compact_pulse validated against bundled agent_response_compact_envelope.v1.json
        compact_proc = self._run_fss([
            "orient", "--json", "--root", str(self.dep_dir), "--view", "pulse", "--compact",
        ])
        self.assertEqual(compact_proc.returncode, 0, compact_proc.stderr.decode())
        compact_doc = self.verifier.strict_json(compact_proc.stdout)
        self.assertEqual(compact_doc["schema"], "fss.agent_response_compact_envelope.v1")
        compact_validator = self.reader.validators["agent_response_compact_envelope.v1.json"]
        errors = list(compact_validator.iter_errors(compact_doc))
        self.assertEqual(errors, [], f"compact pulse failed bundled schema: {errors}")

        # 3. AOP-001 session open
        open_proc = self._run_fss([
            "session", "open", "--json", "--root", str(self.dep_dir),
            "--mission", "rc-t72 offline verification",
            "--objective", "validate shipped schema closure",
            "--budget-tokens", "8000",
        ])
        self.assertEqual(open_proc.returncode, 0, open_proc.stderr.decode())
        open_reply = self.verifier.strict_json(open_proc.stdout)
        self.assertTrue(self.reader.verify(open_reply))
        replies_with_payload.append(("session:open", open_proc.stdout))
        session_id = open_reply["sessionId"]
        self.assertTrue(session_id)

        # 4. AOP-004 follow from current anchor
        orient_brief = self.verifier.strict_json(replies_with_payload[0][1])
        anchor_token = next(
            p for p in orient_brief["proofPointers"] if isinstance(p, str) and p.startswith("anchor:")
        )
        follow_proc = self._run_fss([
            "follow", "--json", "--root", str(self.dep_dir), "--since", anchor_token, "--view", "brief",
        ])
        self.assertEqual(follow_proc.returncode, 0, follow_proc.stderr.decode())
        follow_reply = self.verifier.strict_json(follow_proc.stdout)
        self.assertTrue(self.reader.verify(follow_reply))
        replies_with_payload.append(("follow", follow_proc.stdout))

        # 5. AOP-011 handoff
        handoff_proc = self._run_fss([
            "handoff", "--json", "--root", str(self.dep_dir), "--session", session_id,
        ])
        self.assertEqual(handoff_proc.returncode, 0, handoff_proc.stderr.decode())
        handoff_reply = self.verifier.strict_json(handoff_proc.stdout)
        self.assertTrue(self.reader.verify(handoff_reply))
        replies_with_payload.append(("handoff", handoff_proc.stdout))
        handoff_id = handoff_reply["payload"]["handoffId"]

        # 6. AOP-002 session resume
        resume_proc = self._run_fss([
            "session", "resume", "--json", "--root", str(self.dep_dir),
            "--handoff", handoff_id,
        ])
        self.assertEqual(resume_proc.returncode, 0, resume_proc.stderr.decode())
        resume_reply = self.verifier.strict_json(resume_proc.stdout)
        self.assertTrue(self.reader.verify(resume_reply))
        replies_with_payload.append(("session:resume", resume_proc.stdout))

        # 7. AOP-014 doctor --agent
        doctor_proc = self._run_fss([
            "doctor", "--agent", "--json", "--root", str(self.dep_dir),
        ])
        self.assertEqual(doctor_proc.returncode, 0, doctor_proc.stderr.decode())
        doctor_reply = self.verifier.strict_json(doctor_proc.stdout)
        self.assertTrue(self.reader.verify(doctor_reply))
        replies_with_payload.append(("doctor:agent", doctor_proc.stdout))

        # 8. Refused / unsupported operation returns stable refusal envelope (payload: null)
        refused_proc = self._run_fss([
            "orient", "--json", "--root", str(self.dep_dir),
            "--view", "brief", "--budget-tokens", "1",
        ])
        self.assertNotEqual(refused_proc.returncode, 0, "1-token budget must refuse")
        refused_reply = self.verifier.strict_json(refused_proc.stdout)
        self.assertFalse(self.reader.verify(refused_reply), "refusal should have null payload")
        self.assertEqual(refused_reply["outcome"], "refused")
        refusal_replies.append(("orient:budget-refused", refused_proc.stdout))

        # 9. Invoke the relocated standalone verify_agent_reply.py CLI end-to-end from empty cwd!
        reply_files = []
        for idx, (label, raw) in enumerate(replies_with_payload + refusal_replies):
            p = self.root / f"reply_{idx}_{label.replace(':', '_')}.json"
            p.write_bytes(raw)
            reply_files.append(str(p))

        cli_check = subprocess.run(
            ["python3", "-B", str(self.relocated_verifier),
             "--bundle", str(self.bundle_path),
             "--sha256", self.bundle_sha256,
             *reply_files],
            cwd=str(self.work_dir),
            env={**self.env, "PATH": os.environ.get("PATH", "")},
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(cli_check.returncode, 0, f"standalone CLI verifier failed: {cli_check.stderr}")
        summary = json.loads(cli_check.stdout)
        self.assertEqual(summary["envelopes"], len(reply_files))
        self.assertEqual(summary["payloads"], len(replies_with_payload))

    def test_relocated_reader_prices_and_checks_compact_replay(self):
        root = str(self.root / "quote")
        self._run_fss(["quickstart", "rtsp://127.0.0.1:8554/front",
                       "--root", root, "--no-model", "--json"], check=True)
        principal = "principal:offline"
        read = ["orient", "--json", "--root", root, "--principal", principal]
        rejected = self.verifier.Rejected
        for view, budget in (("pulse", 300), ("brief", 1600), ("epistemic_map", 3000)):
            with self.subTest(view=view):
                request = [*read, "--view", view, "--budget-tokens", str(budget)]
                wire = self._run_fss([*request, "--compact"], check=True).stdout
                full = self._run_fss([*request, "--full"], check=True).stdout
                quote = self.verifier.strict_json(wire)
                with self.assertRaises(rejected):
                    self.reader.verify(quote)
                native = full.removesuffix(b"\n")
                price = len(native)
                inspect = self.reader.verify_compact
                summary = inspect(wire, principal, price)
                self.assertEqual(summary["fullBytes"], price)
                self.assertEqual(summary["wireBytes"], len(wire) - 1)
                self.assertFalse(summary["hydrated"])
                hydrated = self._run_fss([*read, "--hydrate-compact", wire.decode().rstrip("\n"),
                                          "--max-hydration-bytes", str(price)], check=True).stdout
                self.assertEqual(hydrated, full)
                for ending in (b"", b"\n", b"\r\n"):
                    result = inspect(wire[:-1] + ending, principal, price, native + ending)
                    self.assertEqual(result, dict(summary, hydrated=True))
                for caller, grant, paid in [
                    ("principal:other", price, None), (principal, price - 1, None),
                    (principal, price, full + b"\n"), (principal, price, b" " + native),
                ]:
                    with self.assertRaises(rejected):
                        inspect(wire, caller, grant, paid)
                legacy = wire.replace(b"agent_response_compact_envelope", b"agent_response_envelope")
                for invalid in (legacy, full, wire + b" " * 4096, wire.replace(
                        b'"estimatedTokens":', b'"estimatedTokens":0,"estimatedTokens":')):
                    with self.assertRaises(rejected):
                        inspect(invalid, principal, price)

                def altered(path, replacement):
                    doc = copy.deepcopy(quote)
                    parent = doc
                    for key in path[:-1]:
                        parent = parent[key]
                    self.assertNotEqual(parent[path[-1]], replacement)
                    parent[path[-1]] = replacement
                    return json.dumps(doc, separators=(",", ":")).encode()

                pulse = view == "pulse"
                handle = ["hydration"] if pulse else ["hydrationHandles", "fullCapsule"]
                other = "sha256:" + "0" * 64
                profile = self.verifier.basis_digest(self.bundle_obj["contractBases"][1])
                for path, value in [
                    (["view" if pulse else "effectiveViewId"], "AVIEW-002" if pulse else "AVIEW-001"),
                    (["contractBasisDigest"], other), (["contractBasisDigest"], profile),
                    (handle + ["requires"], "unknown"), (handle + ["estimatedTokens"], 1),
                    (["compressionReceipt", "warnings" if pulse else "preservedWarnings"], 100),
                ]:
                    with self.assertRaises(rejected):
                        inspect(altered(path, value), principal, price)
                for path, value in [
                    (["anchor", "root"], other), (["decisionFingerprint"], other),
                    (["compressionReceipt", "digest" if pulse else "receiptDigest"], other),
                    (handle + ["budgetTokens"], budget - 1),
                    (["epistemicState"], "conflicted"),
                    (([] if pulse else ["payload"]) + ["coverageStatus"], "complete_for_declared_domain"),
                ]:
                    with self.assertRaises(rejected):
                        inspect(altered(path, value), principal, price, full)

                actions = ["affordances"] if pulse else ["payload", "affordances"]
                with self.assertRaises(rejected):
                    inspect(altered(actions, []), principal, price, full)
                paused = altered(handle, dict(v=2, status="resnapshot_required",
                                              reason="safety_context_requires_full_view",
                                              operation="session.orient"))
                stopped = inspect(paused, principal, price)
                self.assertTrue(stopped["resnapshotRequired"])
                self.assertNotIn("fullBytes", stopped)
                with self.assertRaises(rejected):
                    inspect(paused, principal, price, full)

                quote_path, full_path = self.root / "quote.json", self.root / "paid.json"
                quote_path.write_bytes(wire)
                full_path.write_bytes(full)
                command = [sys.executable, "-IB", str(self.relocated_verifier),
                           "--bundle", str(self.bundle_path), "--sha256", self.bundle_sha256,
                           "--compact", "--principal", principal, "--hydrated", str(full_path),
                           "--max-hydration-bytes"]
                for amount, code in ((price, 0), (price - 1, 1)):
                    proc = subprocess.run([*command, str(amount), str(quote_path)], cwd=self.work_dir,
                                          env=self.env, capture_output=True, timeout=30)
                    self.assertEqual(proc.returncode, code, proc.stderr[:120])
                    self.assertNotIn(principal.encode(), proc.stdout + proc.stderr)
                    if code == 0:
                        self.assertEqual(json.loads(proc.stdout), dict(summary, hydrated=True))
                    else:
                        self.assertEqual(proc.stdout, b"")

    def test_04_negative_mutations_all_fail_closed(self):
        """Deleting a child, changing bytes, substituting same-basename, mutating escaped pointer,
        and tampering with bundle SHA-256 must ALL fail closed; only original closure passes."""
        Rejected = self.verifier.Rejected

        def check_mutated(mutated_bundle, expected_pin=None):
            raw = json.dumps(mutated_bundle).encode("utf-8")
            pin = expected_pin if expected_pin is not None else hashlib.sha256(raw).hexdigest()
            with self.assertRaises(Rejected):
                self.verifier.Reader(raw, pin)

        # Mutation 1: Delete a child (sensor_capsule.v1.json)
        deleted_child = copy.deepcopy(self.bundle_obj)
        deleted_child["resources"] = [
            r for r in deleted_child["resources"] if r["name"] != "sensor_capsule.v1.json"
        ]
        check_mutated(deleted_child)

        # Mutation 2a: Change child bytes WITHOUT updating digest
        changed_stale_digest = copy.deepcopy(self.bundle_obj)
        for r in changed_stale_digest["resources"]:
            if r["name"] == "sensor_capsule.v1.json":
                r["source"] = r["source"] + " "
                break
        check_mutated(changed_stale_digest)

        # Mutation 2b: Change child bytes AND update digest, removing referenced `$defs/digest`
        changed_broken_target = copy.deepcopy(self.bundle_obj)
        for r in changed_broken_target["resources"]:
            if r["name"] == "sensor_capsule.v1.json":
                doc = json.loads(r["source"])
                doc["$defs"].pop("digest", None)
                new_src = json.dumps(doc)
                r["source"] = new_src
                r["digest"] = "sha256:" + hashlib.sha256(new_src.encode("utf-8")).hexdigest()
                break
        check_mutated(changed_broken_target)

        # Mutation 3a: Duplicate same-basename document
        dup_basename = copy.deepcopy(self.bundle_obj)
        sensor_row = next(r for r in dup_basename["resources"] if r["name"] == "sensor_capsule.v1.json")
        dup_basename["resources"].append(copy.deepcopy(sensor_row))
        check_mutated(dup_basename)

        # Mutation 3b: Substitute a same-basename document with a foreign `$id`
        sub_basename = copy.deepcopy(self.bundle_obj)
        for r in sub_basename["resources"]:
            if r["name"] == "sensor_capsule.v1.json":
                forged = json.dumps({
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "$id": "https://evil.example/schemas/sensor_capsule.v1.json",
                    "$defs": {"digest": {"type": "string"}},
                })
                r["source"] = forged
                r["digest"] = "sha256:" + hashlib.sha256(forged.encode("utf-8")).hexdigest()
                r["baseUri"] = "https://evil.example/schemas/sensor_capsule.v1.json"
                break
        check_mutated(sub_basename)

        # Mutation 4: Mutate an escaped JSON pointer (`~2` invalid escape)
        bad_escape = copy.deepcopy(self.bundle_obj)
        for r in bad_escape["resources"]:
            if r["name"] == "agent_response_envelope.v1.json":
                mutated_src = r["source"].replace(
                    "sensor_capsule.v1.json#/$defs/digest",
                    "sensor_capsule.v1.json#/$defs/di~2gest",
                    1,
                )
                self.assertNotEqual(mutated_src, r["source"])
                r["source"] = mutated_src
                r["digest"] = "sha256:" + hashlib.sha256(mutated_src.encode("utf-8")).hexdigest()
                break
        check_mutated(bad_escape)

        # Mutation 5: Tampered bundle SHA-256 pin against original bytes
        bad_pin = ("0" if self.bundle_sha256[0] != "0" else "1") + self.bundle_sha256[1:]
        with self.assertRaises(Rejected):
            self.verifier.Reader(self.bundle_raw, bad_pin)

        # Control: original unmodified bundle still passes cleanly!
        ok_reader = self.verifier.Reader(self.bundle_raw, self.bundle_sha256)
        self.assertEqual(len(ok_reader.catalog.docs), len(self.bundle_obj["resources"]))


    def test_operational_negotiation_in_an_empty_directory(self):
        """RC-T151. Independently pin selectors, shared registry and all contract generations."""
        wire = self.verifier
        site = str(self.root / "operational")
        self._run_fss(["quickstart", "rtsp://127.0.0.1:8554/ops", "--root", site, "--json"], check=True)
        command = ["query", "--target", "privacy-masks", "--principal", "principal:reader",
                   "--json", "--root", site]
        grant = "CAP-AGENT-QUERY-001"
        answer = wire.strict_json(self._run_fss(command + ["--capability", grant], check=True).stdout)
        denied = wire.strict_json(self._run_fss(command).stdout)
        self.assertTrue(self.reader.verify(answer))
        self.assertFalse(self.reader.verify(denied))
        self.assertEqual(denied["errorId"], "ERR-CAPABILITY-DENIED-001")
        self.assertEqual(answer["effectiveCapabilities"], [grant])
        self.assertEqual(wire.basis_digest(answer["contractBasis"]), wire.OPS_PIN)
        self.assertEqual(len(self.reader.catalog.bases), 7)
        self.assertTrue(self.reader.verify(dict(reversed(answer.items()))))

        def wrong(doc):
            self.assertTrue(self.reader.validators[wire.ENVELOPE].is_valid(doc))
            with self.assertRaises(wire.Rejected):
                self.reader.verify(doc)

        for reply in (answer, denied):
            for basis in self.reader.catalog.bases:
                if basis != reply["contractBasis"]:
                    wrong(dict(reply, contractBasis=basis))
            wrong(dict(reply, payloadSchema="fss.agent_cognitive_envelope.v1"))
            wrong(dict(reply, recoveryClass="resume_from_continuation"))
            for other in ("CAP-AGENT-HYDRATE-H3-001", "CAP-AGENT-PLAN-COMMIT-001"):
                wrong(dict(reply, effectiveCapabilities=[grant, other]))
        wrong(dict(denied, effectiveCapabilities=[grant]))
        wrong(dict(answer, payloadSchema="fss.agent_ops_holds.v1"))

        def open_bundle(bundle):
            raw = json.dumps(bundle, separators=(",", ":")).encode()
            return wire.Reader(raw, hashlib.sha256(raw).hexdigest())

        # A fresh outer checksum cannot legitimize a different selector registry.
        fields = ["agentOperations", "operationCrosswalk", "operationalProfile"]
        for key in fields:
            with self.assertRaises(wire.Rejected):
                open_bundle(dict(self.bundle_obj, **{key: self.bundle_obj[key] + " "}))
        # A six-basis export may include the schemas as ordinary resources.
        # Possessing those documents grants no operational selector.
        old = {key: value for key, value in self.bundle_obj.items() if key not in fields}
        old["contractBases"] = [b for b in old["contractBases"] if wire.basis_digest(b) != wire.OPS_PIN]
        previous = open_bundle(old)
        orient = self._run_fss(["orient", "--root", site, "--json", "--view", "brief"], check=True)
        self.assertTrue(previous.verify(wire.strict_json(orient.stdout)))
        for reply in (answer, denied):
            with self.assertRaises(wire.Rejected):
                previous.verify(reply)

    def test_05_optional_intervention_branch_and_receipt(self):
        """Use only the relocated bundle. No model may imply an effect or revise an observation."""
        docs = self.reader.catalog.docs
        registry = Registry().with_resources(
            (uri, Resource.from_contents(docs[name])) for uri, name in self.reader.catalog.bindings.items()
        )
        request = docs["event_counterfactual_request.v1.json"]
        result = docs["event_counterfactual.v1.json"]
        self.assertNotIn("causal_scm", request["required"])
        self.assertNotIn("causal_scm", result["required"])
        for doc in (request, result):
            self.assertIn("causal_scm", doc["properties"])
            self.assertIs(doc["additionalProperties"], False)

        def selector(doc):
            return Draft202012Validator(
                {"$ref": doc["$id"] + "#/properties/causal_scm"}, registry=registry
            )

        model = selector(request)
        receipt = selector(result)
        ask = dict(nodes=[dict(id="x", unmeasured=False, parents=[]),
                          dict(id="y", unmeasured=False, parents=["x"])],
                   treatment="x", outcome="y", intervened_value=True)
        model.validate(ask)
        model.validate(dict(ask, exogenous_u={"x": False}, observed_risk_ratio_milli=1_000_000))
        for change in ({"nodes": []}, {"nodes": ask["nodes"] * 129}, {"treatment": "a" * 129},
                       {"effect_authority": True}, {"exogenous_u": {"x": 1}},
                       {"observed_risk_ratio_milli": 0}, {"observed_risk_ratio_milli": 1_000_001},
                       {"nodes": [dict(ask["nodes"][0], threshold_parents=257)]}):
            self.assertFalse(model.is_valid(dict(ask, **change)))

        identified = dict(schema="fss.causal_counterfactual.v1", graph_fingerprint="sha256:" + "a" * 64,
                          treatment="x", intervened_value=True, outcome="y", factual_outcome=False,
                          identified_counterfactual_outcome=True, flipped_outcome=True, identifiable=True,
                          adjustment_set=[], unmeasured_confounders=[], witness_code=None, e_value_milli=1000,
                          receipt_digest="sha256:" + "b" * 64, grants_effect_authority=False,
                          rewrites_observation=False)
        unresolved = dict(identified, identifiable=False, identified_counterfactual_outcome=None,
                          flipped_outcome=None, adjustment_set=None, unmeasured_confounders=["u"],
                          witness_code="ERR-SCM-NON-IDENTIFIABLE-CONFOUNDER")
        for valid in (identified, unresolved):
            receipt.validate(valid)
            for changed in ({"identifiable": not valid["identifiable"]}, {"rewrites_observation": True},
                            {"grants_effect_authority": True}, {"effect_authority": True},
                            {"receipt_digest": "missing"}, {"e_value_milli": 0}):
                self.assertFalse(receipt.is_valid(dict(valid, **changed)))
            for field in valid:
                self.assertFalse(receipt.is_valid({k: v for k, v in valid.items() if k != field}))
        self.assertFalse(receipt.is_valid(dict(unresolved, identified_counterfactual_outcome=False)))
        self.assertFalse(receipt.is_valid(dict(identified, unmeasured_confounders=["u"])))

        # Isolate the cross-object condition from the unrelated event and ablation fields.
        link = Draft202012Validator({k: result[k] for k in ("if", "then", "else")})
        for scenario, outcome in (({}, {}), ({"causal_scm": ask}, {"causal_scm": identified})):
            link.validate(dict(outcome, request=scenario))
        self.assertFalse(link.is_valid(dict(request={"causal_scm": ask})))
        self.assertFalse(link.is_valid(dict(request={}, causal_scm=identified)))


if __name__ == "__main__":
    unittest.main()
