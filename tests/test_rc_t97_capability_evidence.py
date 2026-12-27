"""RC-104 / RC-T97 catalog controls. Run with FSS_BIN naming the installed fss.

Each check runs in a fresh, empty directory. These checks certify neither a
deployment capability nor the outcome of any test referenced by the catalog.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import capability_evidence as audit  # noqa: E402


class CatalogSnapshotTests(unittest.TestCase):
    def test_package_identity_is_separate_from_the_recorded_diagnostic_build(self):
        recorded, _, _ = audit.load_inventory(ROOT)
        original = audit.encode(recorded)
        self.assertEqual(audit.check_live_index(recorded, recorded, None), recorded["buildProvenance"])
        for mode, binding in (("git_checkout", "clean_git"), ("archive_snapshot", "clean_archive")):
            source = dict(clean_tree=True, source_kind=mode, manifest_root_sha256=audit.digest(b"manifest"))
            if mode == "git_checkout":
                source.update(git_commit_sha="a" * 40, git_tree_sha256="b" * 40)
            identity = dict(recorded["buildProvenance"], clean_tree=True,
                            source_mode=mode, binding_status=binding,
                            git_commit_sha=source.get("git_commit_sha"),
                            git_tree_sha256=source.get("git_tree_sha256"),
                            manifest_root_sha256=source["manifest_root_sha256"],
                            admission_receipt_sha256=audit.TREE.build_env_vars(source)["FSS_BUILD_ADMISSION_DIGEST"])
            live = dict(recorded, buildProvenance=identity)
            self.assertEqual(audit.check_live_index(recorded, live, source), identity)
            for key in (*identity, "notRegistered"):
                bad = dict(identity)
                bad[key] = 1 if key == "clean_tree" else "different"
                with self.subTest(mode=mode, key=key), self.assertRaises(ValueError):
                    audit.check_live_index(recorded, dict(live, buildProvenance=bad), source)
            for bad_source in [None, dict(source, clean_tree=False),
                               dict(source, manifest_root_sha256=audit.digest(b"older"))]:
                with self.assertRaises(ValueError):
                    audit.check_live_index(recorded, live, bad_source)
            for bad_live in (recorded, dict(live, qualified=["not-qualified"]),
                             dict(live, implemented=live["implemented"][:-1]),
                             dict(live, buildProvenance=dict(reversed(identity.items())))):
                with self.assertRaises(ValueError):
                    audit.check_live_index(recorded, bad_live, source)
            self.assertEqual(audit.encode(recorded), original)

    def test_changed_claims_refuse_even_with_a_consistent_inner_digest(self):
        public = audit.decode((ROOT / audit.INDEX).read_bytes())
        original, _, _ = audit.load_inventory(ROOT)
        basis = original["buildProvenance"]
        for path, replacement, reason in [
            (("proof_receipts",), [], "unsupported_claim"),
            (("proof_receipts",), {"feature": "pass"}, "unsupported_claim"),
            (("badge_summary", "qualified_count"), False, "badge_drift"),
            (("badge_summary", "implemented_count"), 0, "badge_drift"),
            (("source_command",), "fss version --json", "website_schema"),
            (("capabilities", "buildProvenance", "clean_tree"), 0, "unbound_record_identity"),
            (("capabilities", "buildProvenance", "other"), True, "unbound_record_identity"),
            (("capabilities", "qualified"), ["unknown"], "unsupported_claim"),
        ]:
            with self.subTest(path=path, value=replacement):
                changed = copy.deepcopy(public)
                target = changed
                for field in path[:-1]:
                    target = target[field]
                target[path[-1]] = replacement
                changed["capabilities_sha256"] = audit.digest(audit.encode(changed["capabilities"]))
                with self.assertRaisesRegex(ValueError, reason):
                    audit.checked_index(changed, original["version"], basis["toolchain_channel"])


class CapabilityEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = Path(os.environ["FSS_BIN"]).absolute()
        if cls.binary.name != "fss" + audit.package_cli.SUFFIX:
            raise ValueError("FSS_BIN must name the actual catalog owner")
        cls.source = Path(os.environ.get("FSS_RC_T97_SOURCE", ROOT)).resolve(strict=True)
        cls.pin = os.environ.get("FSS_RC_T97_UNBOUND_SHA256")
        schema = audit.decode((cls.source / "schemas/capability_evidence.v1.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="catalog-")
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)
        self.entry_stamp = audit.package_cli.fingerprint(self.binary)

    def tearDown(self):
        self.assertEqual(list(self.cwd.iterdir()), [])
        self.assertEqual(audit.package_cli.fingerprint(self.binary), self.entry_stamp)

    def invoke(self, *args, expected=None):
        proc = subprocess.run(
            [self.binary, "capabilities", *args], cwd=self.cwd, capture_output=True, timeout=10,
            env={"PATH": str(self.binary.parent), "LC_ALL": "C", "HOME": str(self.cwd)},
        )
        if expected:
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")
            self.assertIn(expected, proc.stderr)
            self.assertNotIn(b"do-not-echo", proc.stderr)
            return None
        self.assertEqual(proc.returncode, 0)
        return proc.stdout

    def card(self, key):
        raw = self.invoke("--json", "--evidence", key)
        self.assertTrue(0 < len(raw) <= 8192)
        self.assertEqual(raw, self.invoke("--evidence", key, "--json"))
        data = audit.decode(raw)
        self.validator.validate(data)
        self.assertEqual(data["id"], key)
        return data

    def test_every_key_has_one_exact_trace_and_no_deployment_grant(self):
        index = audit.decode(self.invoke("--json"))
        self.assertEqual(index["qualified"], [])
        report = {}
        audit.audit(self.binary.parent, self.source, self.pin, report)
        self.assertEqual(report["status"], "catalog_checked")
        self.assertEqual(report["buildProvenance"], index["buildProvenance"])
        observed = {r["id"]: r for r in report["records"]}
        self.assertEqual(len(observed), report["recordCount"])
        known = set()
        for tier in ("implemented", "partial", "not_implemented"):
            self.assertTrue(index[tier])
            self.assertEqual(index[tier], sorted(set(index[tier])))
            for key in index[tier]:
                with self.subTest(key=key):
                    self.assertNotIn(key, known)
                    known.add(key)
                    row = observed[key]
                    self.assertEqual(row["tier"], tier)
                    self.assertGreater(row["elapsedNs"], 0)
                    raw = self.invoke("--evidence", key, "--json")
                    self.assertEqual(row["stdoutBytes"], len(raw))
                    self.assertEqual(row["stdoutDigest"], audit.digest(raw))
                    data = audit.decode(raw)
                    self.validator.validate(data)
                    self.assertEqual(data["buildProvenance"], index["buildProvenance"])
                    self.assertEqual((data["id"], data["tier"]), (key, tier))
                    self.assertIs(data["grantsAuthority"], False)
                    self.assertIs(data["qualified"], False)
                    self.assertEqual(data["observedScopes"], [])
                    check = self.source / data["checkSource"]
                    self.assertEqual(report["sourceDigests"][data["checkSource"]], audit.digest(check.read_bytes()))
        self.assertEqual(set(observed), known)
        self.assertIn("live_twin_handoff_and_obj_glb_bridge", index["partial"])
        self.assertGreater(len(known), 80)
        self.assertEqual(observed["slab_spsc_zero_alloc_frame_ring"]["scope"], "fixture")
        self.assertIsNone(observed["rtp_over_udp"]["entry"])
        verifier, = [row for key, row in observed.items() if key.startswith("second_verifier_model_package:")]
        self.assertTrue(verifier["entry"].endswith("::run_proposal_review"))

    def test_lookup_refusals_do_not_echo_untrusted_ids_or_offer_any_output(self):
        missing, duplicate, malformed = (
            b"ERR-CLI-MISSING-VALUE-001", b"ERR-CLI-DUPLICATE-OPTION-001", b"ERR-CLI-MALFORMED-VALUE-001"
        )
        for reason, argv in [
            (missing, ["--evidence", "deployment_doctor"]),
            (missing, ["--json", "--evidence"]),
            (missing, ["--evidence", "--json"]),
            (duplicate, ["--json", "--evidence", "deployment_doctor", "--evidence", "rtp_over_udp"]),
            (duplicate, ["--json", "--evidence", "deployment_doctor", "--json"]),
            (malformed, ["--evidence", "deployment_doctor", "--schema-bundle", "--json"]),
            (malformed, ["--json", "--evidence", "do-not-echo"]),
            (malformed, ["--json", "--evidence", "uvc_acquisition"]),
            (malformed, ["--json", "--evidence", "unified_fss_cli_grammar:15_domains_70_verbs_canonical_handles"]),
        ]:
            with self.subTest(argv=argv):
                self.invoke(*argv, expected=reason)

    def test_schema_and_owner_both_reject_promotion_and_substitution(self):
        index, traces, _ = audit.load_inventory(self.source)
        self.assertEqual(index["qualified"], [])
        for key in ("slab_spsc_zero_alloc_frame_ring", "rtp_over_udp", "deployment_doctor"):
            original = self.card(key)
            identity = original["buildProvenance"]
            audit.check_card(original, traces[key], identity)
            for field, value in [
                ("qualified", True), ("observedScopes", ["installed"]), ("grantsAuthority", 1),
                ("scope", "qualified"), ("validity", "permanent"), ("evidenceStatus", "measured"),
                ("cargoFeatures", ["unregistered"]), ("checkSource", "../outside.rs"),
                ("id", "unknown"), ("firstConsumer", "different consumer"),
            ]:
                changed = copy.deepcopy(original)
                changed[field] = value
                with self.subTest(key=key, field=field):
                    if field not in {"id", "firstConsumer"}:
                        self.assertFalse(self.validator.is_valid(changed))
                    with self.assertRaisesRegex(ValueError, "card_mismatch"):
                        audit.check_card(changed, traces[key], identity)
            with self.assertRaisesRegex(ValueError, "card_mismatch"):
                audit.check_card(original, traces[key], dict(identity, package_version="stale"))
            with self.assertRaises(ValueError):
                audit.decode(b'{"qualified":false,"qualified":false}')

    def test_other_program_identity_and_missing_owner_cannot_publish_a_report(self):
        for location, pin in [
            (self.cwd / "missing", None), (self.binary.parent, "sha256:" + "0" * 64),
        ]:
            report = {}
            with self.assertRaises((OSError, ValueError)):
                audit.audit(location, self.source, pin, report)
            self.assertNotIn("records", report)
            self.assertNotIn("status", report)
        with self.assertRaisesRegex(ValueError, "time_budget"):
            audit.observe(self.binary, str(self.cwd), ["capabilities", "--json"], 0, 1024)
        with self.assertRaisesRegex(ValueError, "output_size"):
            audit.observe(self.binary, str(self.cwd), ["capabilities", "--json"], 1 << 62, 1)


if __name__ == "__main__":
    unittest.main()
