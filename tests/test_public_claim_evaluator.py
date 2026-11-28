#!/usr/bin/env python3
"""Comprehensive unit, property, fault, cancellation, tamper, and E2E test suite
for `scripts/public_claim_evaluator.py` (`FSS-195` / `fss-x4a.26.15`).
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import public_claim_evaluator as pce  # noqa: E402
import qualification_receipt  # noqa: E402

NOW = dt.datetime(2026, 11, 22, 12, 0, 0, tzinfo=dt.timezone.utc)
BASIS = pce.sha256_bytes(b"fss.contract_basis.test.fss195.v1")


def _make_fixture_env(base: Path) -> tuple[Path, dict[str, Any], pce.EvaluationAuthority]:
    """Builds a self-contained root with real repo registries, a valid artifact,
    a passing qualification receipt, a valid proof bundle, and a matching claim manifest."""
    (base / "architecture").mkdir(parents=True, exist_ok=True)
    for name in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
        (base / "architecture" / name).write_bytes((REPO_ROOT / "architecture" / name).read_bytes())

    art_dir = base / "qualification-artifacts" / "unit"
    art_dir.mkdir(parents=True, exist_ok=True)
    art_bytes = b'{"p95Ms":3.5,"samples":200}\n'
    (art_dir / "meas.json").write_bytes(art_bytes)
    art_dig = pce.sha256_bytes(art_bytes)

    receipt = {
        "schema": qualification_receipt.RECEIPT_SCHEMA,
        "receiptId": "local:perf:unit01",
        "laneId": "QL-PERF-001",
        "sourceCommit": "git:abcdef0123456789",
        "sourceTree": pce.sha256_bytes(b"tree"),
        "siblingClosureDigest": pce.sha256_bytes(b"siblings"),
        "cargoLockDigest": pce.sha256_bytes(b"lock"),
        "toolchain": "nightly-2026-08-31",
        "hostIdentity": pce.sha256_bytes(b"host"),
        "target": "x86_64-unknown-linux-gnu",
        "features": [],
        "commands": [{"argv": ["scripts/qualify.sh", "--lane", "perf"], "status": "passed", "outputDigest": art_dig}],
        "artifactManifestDigest": art_dig,
        "startedAt": {"earliestNs": 1, "latestNs": 1, "clockBasis": "host-realtime"},
        "finishedAt": {"earliestNs": 2, "latestNs": 2, "clockBasis": "host-realtime"},
        "status": "passed",
    }
    qualification_receipt.write_json_atomic(art_dir / "qualification-receipt.json", receipt, sort_keys=True)

    bundle = {
        "schema": "fss.proof_bundle.v1",
        "claimId": "CLAIM-SLO-UNIT-001",
        "claimClass": "slo",
        "status": "passed",
        "supportedLevel": "qualified",
        "implementationDirty": False,
        "contractBasisDigest": BASIS,
        "toolchain": "nightly-2026-08-31",
        "generations": {"model": "gen:model:v2", "ontology": "gen:fss1:v1"},
        "validFromUtc": "2026-11-01T00:00:00Z",
        "expiresAtUtc": "2026-12-31T00:00:00Z",
        "measuredScope": {
            "targets": ["x86_64-unknown-linux-gnu"],
            "profiles": ["reference-cpu"],
            "devices": ["fixture-mjpeg-v1"],
        },
        "evidence": {
            "operation_cost_row": "COST-DEC-001",
            "measurement_artifact": "qualification-artifacts/unit/meas.json",
            "environment_manifest": "env:linux-x86_64",
        },
        "artifacts": [{"path": "qualification-artifacts/unit/meas.json", "digest": art_dig}],
        "qualificationReceiptPath": "qualification-artifacts/unit/qualification-receipt.json",
        "exclusions": [],
    }
    bundle["contentDigest"] = pce.compute_public_bundle_digest(bundle)
    bundle_rel = "qualification-artifacts/unit/bundle.json"
    qualification_receipt.write_json_atomic(base / bundle_rel, bundle, sort_keys=True)

    manifest = {
        "schema": pce.CLAIM_MANIFEST_SCHEMA,
        "claims": [
            {
                "claimId": "CLAIM-SLO-UNIT-001",
                "claimClass": "slo",
                "claimLevel": "qualified",
                "statement": "Decode p95 <= 5ms on x86_64-unknown-linux-gnu reference-cpu",
                "scope": {
                    "targets": ["x86_64-unknown-linux-gnu"],
                    "profiles": ["reference-cpu"],
                    "readinessDimensions": ["R10", "R15"],
                },
                "proofBundlePath": bundle_rel,
                "proofBundleDigest": bundle["contentDigest"],
                "contractBasisDigest": BASIS,
                "disclosedExclusions": [],
                "expiresAtUtc": "2026-12-31T00:00:00Z",
            }
        ],
    }
    auth = pce.EvaluationAuthority(
        principal="operator:unit-test",
        capability="CAP-CLAIM-EVAL-001",
        as_of_utc=NOW,
        expected_contract_basis_digest=BASIS,
        active_generations={"model": "gen:model:v2", "ontology": "gen:fss1:v1"},
    )
    return base, manifest, auth


def _rewrite_bundle(root: Path, rel: str, mutator: Any) -> str:
    path = root / rel
    doc = json.loads(path.read_text(encoding="utf-8"))
    mutator(doc)
    doc["contentDigest"] = pce.compute_public_bundle_digest(doc)
    qualification_receipt.write_json_atomic(path, doc, sort_keys=True)
    return doc["contentDigest"]


class TestPublicClaimEvaluator(unittest.TestCase):
    def test_positive_qualified_and_unpromoted_admissible(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            manifest["claims"].append(
                {
                    "claimId": "CLAIM-TARGET-002",
                    "claimClass": "compatibility",
                    "claimLevel": "target",
                    "statement": "Planned macOS Apple Silicon UVC adapter",
                    "scope": {"targets": ["aarch64-apple-darwin"]},
                }
            )
            rep = pce.evaluate_manifest(manifest, root=root, authority=auth)
            self.assertTrue(rep["ok"], rep["findings"])
            self.assertEqual(rep["state"], "qualified")
            by_id = {c["claimId"]: c for c in rep["claims"]}
            self.assertEqual(by_id["CLAIM-SLO-UNIT-001"]["state"], "qualified")
            self.assertEqual(by_id["CLAIM-TARGET-002"]["state"], "unpromoted_admissible")

    def test_reordered_claims_produce_identical_verdicts_and_ordered_claims(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            c_b = {
                "claimId": "CLAIM-ALPHA-000",
                "claimClass": "slo",
                "claimLevel": "specified",
                "statement": "Specified target before implementation",
                "scope": {"targets": ["x86_64-unknown-linux-gnu"]},
            }
            m1 = copy.deepcopy(manifest)
            m1["claims"].append(c_b)
            m2 = copy.deepcopy(manifest)
            m2["claims"].insert(0, c_b)
            r1 = pce.evaluate_manifest(m1, root=root, authority=auth)
            r2 = pce.evaluate_manifest(m2, root=root, authority=auth)
            self.assertTrue(r1["ok"] and r2["ok"])
            self.assertEqual(r1["claims"], r2["claims"])
            self.assertEqual([c["claimId"] for c in r1["claims"]], ["CLAIM-ALPHA-000", "CLAIM-SLO-UNIT-001"])

    def test_scope_widening_wildcards_and_unmeasured_axes_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))

            # Widened target.
            m_wide = copy.deepcopy(manifest)
            m_wide["claims"][0]["scope"]["targets"].append("aarch64-apple-darwin")
            r_wide = pce.evaluate_manifest(m_wide, root=root, authority=auth)
            self.assertFalse(r_wide["ok"])
            self.assertIn(pce.ERR_SCOPE_WIDENED, {f["error_id"] for f in r_wide["findings"]})

            # Wildcard scope token.
            m_wild = copy.deepcopy(manifest)
            m_wild["claims"][0]["scope"]["targets"] = ["all-platforms"]
            r_wild = pce.evaluate_manifest(m_wild, root=root, authority=auth)
            self.assertFalse(r_wild["ok"])
            self.assertIn(pce.ERR_SCOPE_WILDCARD, {f["error_id"] for f in r_wild["findings"]})

            # Unmeasured axis (`adapters` was never measured in bundle).
            m_unm = copy.deepcopy(manifest)
            m_unm["claims"][0]["scope"]["adapters"] = ["onvif-live"]
            r_unm = pce.evaluate_manifest(m_unm, root=root, authority=auth)
            self.assertFalse(r_unm["ok"])
            self.assertIn(pce.ERR_UNMEASURED_TUPLE, {f["error_id"] for f in r_unm["findings"]})

    def test_exclusions_must_be_disclosed_and_downgrade_unconditional(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            rel = manifest["claims"][0]["proofBundlePath"]
            new_dig = _rewrite_bundle(root, rel, lambda d: d.update({"exclusions": ["arm64-unmeasured"], "knownFailures": ["jitter-spike-2pct"]}))
            manifest["claims"][0]["proofBundleDigest"] = new_dig

            # Hidden exclusion fails closed.
            r_hide = pce.evaluate_manifest(manifest, root=root, authority=auth)
            self.assertFalse(r_hide["ok"])
            self.assertIn(pce.ERR_HIDDEN_EXCLUSION, {f["error_id"] for f in r_hide["findings"]})

            # Disclosing all exclusions while asserting unconditional=True fails closed.
            m_uncond = copy.deepcopy(manifest)
            m_uncond["claims"][0]["disclosedExclusions"] = ["arm64-unmeasured", "jitter-spike-2pct"]
            m_uncond["claims"][0]["unconditional"] = True
            r_uncond = pce.evaluate_manifest(m_uncond, root=root, authority=auth)
            self.assertFalse(r_uncond["ok"])
            self.assertIn(pce.ERR_UNCONDITIONAL_WITH_EXCLUSIONS, {f["error_id"] for f in r_uncond["findings"]})

            # Honest disclosure yields qualified_with_exclusions.
            m_honest = copy.deepcopy(m_uncond)
            m_honest["claims"][0]["unconditional"] = False
            r_honest = pce.evaluate_manifest(m_honest, root=root, authority=auth)
            self.assertTrue(r_honest["ok"], r_honest["findings"])
            self.assertEqual(r_honest["state"], "qualified_with_exclusions")
            self.assertEqual(r_honest["claims"][0]["state"], "qualified_with_exclusions")

    def test_expiry_not_yet_valid_missing_expiry_and_claim_overextension(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))

            # Expired at exact boundary (half-open [validFrom, expiresAt)).
            auth_exp = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=dt.datetime(2026, 12, 31, 0, 0, 0, tzinfo=dt.timezone.utc),
                expected_contract_basis_digest=BASIS,
                active_generations=auth.active_generations,
            )
            r_exp = pce.evaluate_manifest(manifest, root=root, authority=auth_exp)
            self.assertFalse(r_exp["ok"])
            self.assertEqual(r_exp["claims"][0]["state"], "expired")

            # Not yet valid before validFromUtc.
            auth_early = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=dt.datetime(2026, 10, 31, 23, 59, 59, tzinfo=dt.timezone.utc),
                expected_contract_basis_digest=BASIS,
                active_generations=auth.active_generations,
            )
            r_early = pce.evaluate_manifest(manifest, root=root, authority=auth_early)
            self.assertFalse(r_early["ok"])
            self.assertEqual(r_early["claims"][0]["state"], "not_yet_valid")

            # Claim trying to extend expiry past bundle expiry fails closed.
            m_ext = copy.deepcopy(manifest)
            m_ext["claims"][0]["expiresAtUtc"] = "2027-06-01T00:00:00Z"
            r_ext = pce.evaluate_manifest(m_ext, root=root, authority=auth)
            self.assertFalse(r_ext["ok"])
            self.assertIn(pce.ERR_EXPIRED, {f["error_id"] for f in r_ext["findings"]})

            # Tighter (already-expired) claim.expiresAtUtc is enforced even if bundle expires later.
            m_tight = copy.deepcopy(manifest)
            m_tight["claims"][0]["expiresAtUtc"] = "2026-11-22T11:59:59Z"
            r_tight = pce.evaluate_manifest(m_tight, root=root, authority=auth)
            self.assertFalse(r_tight["ok"])
            self.assertEqual(r_tight["claims"][0]["state"], "expired")

            # Malformed claim.expiresAtUtc fails closed even when bundle.expiresAtUtc is valid.
            m_bad_exp = copy.deepcopy(manifest)
            m_bad_exp["claims"][0]["expiresAtUtc"] = "not-a-timestamp"
            r_bad_exp = pce.evaluate_manifest(m_bad_exp, root=root, authority=auth)
            self.assertFalse(r_bad_exp["ok"])
            self.assertIn(pce.ERR_EXPIRY_INVALID, {f["error_id"] for f in r_bad_exp["findings"]})

            # Missing expiry on both claim and bundle fails closed.
            rel = manifest["claims"][0]["proofBundlePath"]
            new_dig = _rewrite_bundle(root, rel, lambda d: d.pop("expiresAtUtc", None))
            m_noexp = copy.deepcopy(manifest)
            m_noexp["claims"][0]["proofBundleDigest"] = new_dig
            m_noexp["claims"][0].pop("expiresAtUtc", None)
            r_noexp = pce.evaluate_manifest(m_noexp, root=root, authority=auth)
            self.assertFalse(r_noexp["ok"])
            self.assertIn(pce.ERR_EXPIRY_MISSING, {f["error_id"] for f in r_noexp["findings"]})

    def test_generation_drift_moving_alias_contract_basis_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            rel = manifest["claims"][0]["proofBundlePath"]

            # Revoked claimId -> distinct `revoked` state.
            auth_rev = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=NOW,
                expected_contract_basis_digest=BASIS,
                active_generations=auth.active_generations,
                revoked_claim_ids=frozenset({"CLAIM-SLO-UNIT-001"}),
            )
            r_rev = pce.evaluate_manifest(manifest, root=root, authority=auth_rev)
            self.assertFalse(r_rev["ok"])
            self.assertEqual(r_rev["claims"][0]["state"], "revoked")

            # Stale generation.
            auth_stale = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=NOW,
                expected_contract_basis_digest=BASIS,
                active_generations={"model": "gen:model:v3", "ontology": "gen:fss1:v1"},
            )
            r_stale = pce.evaluate_manifest(manifest, root=root, authority=auth_stale)
            self.assertFalse(r_stale["ok"])
            self.assertIn(pce.ERR_STALE_GENERATION, {f["error_id"] for f in r_stale["findings"]})

            # ContractBasis drift.
            auth_drift = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=NOW,
                expected_contract_basis_digest=pce.sha256_bytes(b"different-basis"),
                active_generations=auth.active_generations,
            )
            r_drift = pce.evaluate_manifest(manifest, root=root, authority=auth_drift)
            self.assertFalse(r_drift["ok"])
            self.assertIn(pce.ERR_CONTRACT_BASIS_DRIFT, {f["error_id"] for f in r_drift["findings"]})

            # Moving alias (`latest`) refused.
            new_dig = _rewrite_bundle(root, rel, lambda d: d.update({"toolchain": "nightly"}))
            m_alias = copy.deepcopy(manifest)
            m_alias["claims"][0]["proofBundleDigest"] = new_dig
            r_alias = pce.evaluate_manifest(m_alias, root=root, authority=auth)
            self.assertFalse(r_alias["ok"])
            self.assertIn(pce.ERR_MOVING_ALIAS, {f["error_id"] for f in r_alias["findings"]})

    def test_distinct_lifecycle_states_dirty_checkout_tamper_and_prohibited_promotions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            rel = manifest["claims"][0]["proofBundlePath"]

            # Non-terminal bundle states stay distinct (staged, accepted, provisional, derived, indeterminate).
            for st in ("staged", "accepted", "provisional", "derived", "indeterminate"):
                dig = _rewrite_bundle(root, rel, lambda d, s=st: d.update({"status": s}))
                m_st = copy.deepcopy(manifest)
                m_st["claims"][0]["proofBundleDigest"] = dig
                r_st = pce.evaluate_manifest(m_st, root=root, authority=auth)
                self.assertFalse(r_st["ok"])
                self.assertEqual(r_st["claims"][0]["state"], st)

            # Dirty checkout refused for qualified claim.
            dig = _rewrite_bundle(root, rel, lambda d: d.update({"status": "passed", "implementationDirty": True}))
            m_dirty = copy.deepcopy(manifest)
            m_dirty["claims"][0]["proofBundleDigest"] = dig
            r_dirty = pce.evaluate_manifest(m_dirty, root=root, authority=auth)
            self.assertFalse(r_dirty["ok"])
            self.assertIn(pce.ERR_DIRTY_CHECKOUT, {f["error_id"] for f in r_dirty["findings"]})

            # Prohibited promotion refused.
            dig = _rewrite_bundle(root, rel, lambda d: d.update({"implementationDirty": False}))
            m_proh = copy.deepcopy(manifest)
            m_proh["claims"][0]["proofBundleDigest"] = dig
            m_proh["claims"][0]["promotionBasis"] = "source_presence_as_support"
            r_proh = pce.evaluate_manifest(m_proh, root=root, authority=auth)
            self.assertFalse(r_proh["ok"])
            self.assertIn(pce.ERR_PROHIBITED_PROMOTION, {f["error_id"] for f in r_proh["findings"]})

            # Artifact tamper detected by SHA-256 verification.
            (root / "qualification-artifacts" / "unit" / "meas.json").write_bytes(b'{"tampered":true}\n')
            m_tamp = copy.deepcopy(manifest)
            m_tamp["claims"][0]["proofBundleDigest"] = dig
            r_tamp = pce.evaluate_manifest(m_tamp, root=root, authority=auth)
            self.assertFalse(r_tamp["ok"])
            self.assertIn(pce.ERR_EVIDENCE_DIGEST_MISMATCH, {f["error_id"] for f in r_tamp["findings"]})

            # Non-string proofBundleDigest fails closed.
            m_bad_dig = copy.deepcopy(manifest)
            m_bad_dig["claims"][0]["proofBundleDigest"] = 12345
            r_bad_dig = pce.evaluate_manifest(m_bad_dig, root=root, authority=auth)
            self.assertFalse(r_bad_dig["ok"])
            self.assertIn(pce.ERR_EVIDENCE_DIGEST_MISMATCH, {f["error_id"] for f in r_bad_dig["findings"]})

    def test_security_path_escape_symlink_secret_leak_duplicate_budget_and_cancel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))

            # Path traversal refused.
            m_trav = copy.deepcopy(manifest)
            m_trav["claims"][0]["proofBundlePath"] = "../outside.json"
            r_trav = pce.evaluate_manifest(m_trav, root=root, authority=auth)
            self.assertFalse(r_trav["ok"])
            self.assertIn(pce.ERR_PATH_ESCAPE, {f["error_id"] for f in r_trav["findings"]})

            # Symlink refused.
            outside = Path(td) / "real_outside.json"
            outside.write_text("{}", encoding="utf-8")
            sym = root / "qualification-artifacts" / "unit" / "sym.json"
            sym.symlink_to(outside)
            m_sym = copy.deepcopy(manifest)
            m_sym["claims"][0]["proofBundlePath"] = "qualification-artifacts/unit/sym.json"
            r_sym = pce.evaluate_manifest(m_sym, root=root, authority=auth)
            self.assertFalse(r_sym["ok"])
            self.assertIn(pce.ERR_PATH_ESCAPE, {f["error_id"] for f in r_sym["findings"]})

            # Embedded credential URI secret leak refused (and redacted even in claimId).
            m_sec = copy.deepcopy(manifest)
            m_sec["claims"][0]["claimId"] = "rtsp://admin:SuperSecret123@10.0.0.5/stream1"
            r_sec = pce.evaluate_manifest(m_sec, root=root, authority=auth)
            self.assertFalse(r_sec["ok"])
            self.assertIn(pce.ERR_SECRET_LEAK, {f["error_id"] for f in r_sec["findings"]})
            self.assertNotIn("SuperSecret123", json.dumps(r_sec))

            # Duplicate claimId refused.
            m_dup = copy.deepcopy(manifest)
            m_dup["claims"].append(copy.deepcopy(manifest["claims"][0]))
            r_dup = pce.evaluate_manifest(m_dup, root=root, authority=auth)
            self.assertFalse(r_dup["ok"])
            self.assertIn(pce.ERR_DUPLICATE_CLAIM_ID, {f["error_id"] for f in r_dup["findings"]})

            # Budget exhaustion fails closed.
            auth_tiny = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=NOW,
                expected_contract_basis_digest=BASIS,
                budget=pce.EvaluationBudget(max_claims=10, max_bytes=1024 * 1024, max_work_units=1),
            )
            r_bud = pce.evaluate_manifest(manifest, root=root, authority=auth_tiny)
            self.assertFalse(r_bud["ok"])
            self.assertEqual(r_bud["state"], "budget_exhausted")

            # Cancellation at every boundary stays clean and cancelled.
            for boundary in ("manifest_admission", "load_bundle", "check_scope", "check_exclusions", "check_expiry"):
                auth_c = pce.EvaluationAuthority(
                    principal=auth.principal,
                    capability=auth.capability,
                    as_of_utc=NOW,
                    expected_contract_basis_digest=BASIS,
                    cancel_at_step=boundary,
                )
                r_c = pce.evaluate_manifest(manifest, root=root, authority=auth_c)
                self.assertFalse(r_c["ok"])
                self.assertEqual(r_c["state"], "cancelled", boundary)

    def test_e2e_cli_and_standalone_bundle_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fss195-cli-") as td:
            bdir = Path(td) / "bundle"
            p_e2e = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "public_claim_evaluator.py"), "e2e", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            e2e_doc = json.loads(p_e2e.stdout)
            self.assertTrue(e2e_doc["ok"], e2e_doc)

            p_ver = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "public_claim_evaluator.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            self.assertEqual(json.loads(p_ver.stdout)["state"], "verified")

            # Tamper persisted evaluation bundle -> verify-bundle must fail closed!
            eval_file = bdir / "public_claim_evaluation.json"
            tampered = json.loads(eval_file.read_text(encoding="utf-8"))
            tampered["state"] = "qualified"
            eval_file.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
            p_bad = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "public_claim_evaluator.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertEqual(json.loads(p_bad.stdout)["state"], "verification_failed")

    def test_live_repository_audit_cli_passes(self) -> None:
        p = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "public_claim_evaluator.py"), "audit-repo", "--as-of", "2026-11-22T12:00:00Z"],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        doc = json.loads(p.stdout)
        self.assertTrue(doc["ok"], doc)
        self.assertEqual(doc["state"], "qualified")

    def test_fresh_eyes_hardening_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root, manifest, auth = _make_fixture_env(Path(td))
            rel = manifest["claims"][0]["proofBundlePath"]

            # 1. Unpromoted-only manifest must NOT claim overall state="qualified".
            m_unp = {
                "schema": pce.CLAIM_MANIFEST_SCHEMA,
                "claims": [
                    {
                        "claimId": "CLAIM-ONLY-TARGET-001",
                        "claimClass": "compatibility",
                        "claimLevel": "target",
                        "statement": "Planned target only",
                        "scope": {"targets": ["aarch64-apple-darwin"]},
                    }
                ],
            }
            r_unp = pce.evaluate_manifest(m_unp, root=root, authority=auth)
            self.assertTrue(r_unp["ok"], r_unp["findings"])
            self.assertEqual(r_unp["state"], "unpromoted_admissible")

            # 2. Whitespace-padded claimId cannot bypass revocation or duplicate detection.
            m_pad = copy.deepcopy(manifest)
            m_pad["claims"][0]["claimId"] = " CLAIM-SLO-UNIT-001 "
            auth_rev = pce.EvaluationAuthority(
                principal=auth.principal,
                capability=auth.capability,
                as_of_utc=NOW,
                expected_contract_basis_digest=BASIS,
                active_generations=auth.active_generations,
                revoked_claim_ids=frozenset({"CLAIM-SLO-UNIT-001"}),
            )
            r_rev_pad = pce.evaluate_manifest(m_pad, root=root, authority=auth_rev)
            self.assertFalse(r_rev_pad["ok"])
            self.assertEqual(r_rev_pad["claims"][0]["state"], "revoked")

            m_dup_pad = copy.deepcopy(manifest)
            dup_item = copy.deepcopy(manifest["claims"][0])
            dup_item["claimId"] = " CLAIM-SLO-UNIT-001 "
            m_dup_pad["claims"].append(dup_item)
            r_dup_pad = pce.evaluate_manifest(m_dup_pad, root=root, authority=auth)
            self.assertFalse(r_dup_pad["ok"])
            self.assertIn(pce.ERR_DUPLICATE_CLAIM_ID, {f["error_id"] for f in r_dup_pad["findings"]})

            # 3. Non-list prohibitedSignals & non-dict bundle.generations fail closed without crashing.
            m_bad_sig = copy.deepcopy(manifest)
            m_bad_sig["claims"][0]["prohibitedSignals"] = 12345
            r_bad_sig = pce.evaluate_manifest(m_bad_sig, root=root, authority=auth)
            self.assertFalse(r_bad_sig["ok"])
            self.assertIn(pce.ERR_INPUT_INVALID, {f["error_id"] for f in r_bad_sig["findings"]})

            # 4. Secret embedded in expiresAtUtc / claimClass / duplicate claimId is redacted from returned JSON.
            m_sec_exp = copy.deepcopy(manifest)
            m_sec_exp["claims"][0]["expiresAtUtc"] = "rtsp://admin:HiddenPass99@10.0.0.9/live"
            r_sec_exp = pce.evaluate_manifest(m_sec_exp, root=root, authority=auth)
            self.assertFalse(r_sec_exp["ok"])
            self.assertIn(pce.ERR_SECRET_LEAK, {f["error_id"] for f in r_sec_exp["findings"]})
            self.assertNotIn("HiddenPass99", json.dumps(r_sec_exp))

            m_sec_dup = copy.deepcopy(manifest)
            m_sec_dup["claims"][0]["claimId"] = "rtsp://admin:DupSecret77@10.0.0.8/live"
            m_sec_dup["claims"].append(copy.deepcopy(m_sec_dup["claims"][0]))
            r_sec_dup = pce.evaluate_manifest(m_sec_dup, root=root, authority=auth)
            self.assertFalse(r_sec_dup["ok"])
            self.assertNotIn("DupSecret77", json.dumps(r_sec_dup))

            # 5. All-intentionally_omitted artifacts must NOT qualify a promoted claim.
            dig_omit = _rewrite_bundle(
                root, rel, lambda d: d.update({"artifacts": [{"retentionState": "intentionally_omitted"}]})
            )
            m_omit = copy.deepcopy(manifest)
            m_omit["claims"][0]["proofBundleDigest"] = dig_omit
            r_omit = pce.evaluate_manifest(m_omit, root=root, authority=auth)
            self.assertFalse(r_omit["ok"])
            self.assertIn(pce.ERR_EVIDENCE_MISSING, {f["error_id"] for f in r_omit["findings"]})

            # 6. Cited receipt with status=passed but a failed command fails closed.
            rec_path = root / "qualification-artifacts" / "unit" / "qualification-receipt.json"
            rec_doc = json.loads(rec_path.read_text(encoding="utf-8"))
            rec_doc["commands"] = [{"argv": ["scripts/qualify.sh"], "status": "failed"}]
            qualification_receipt.write_json_atomic(rec_path, rec_doc, sort_keys=True)
            dig_bad_gen = _rewrite_bundle(
                root,
                rel,
                lambda d: d.update(
                    {
                        "artifacts": [
                            {
                                "path": "qualification-artifacts/unit/meas.json",
                                "digest": pce.sha256_bytes(
                                    (root / "qualification-artifacts" / "unit" / "meas.json").read_bytes()
                                ),
                            }
                        ],
                        "generations": "not-a-dict",
                    }
                ),
            )
            m_bad_rec = copy.deepcopy(manifest)
            m_bad_rec["claims"][0]["proofBundleDigest"] = dig_bad_gen
            r_bad_rec = pce.evaluate_manifest(m_bad_rec, root=root, authority=auth)
            self.assertFalse(r_bad_rec["ok"])
            err_ids = {f["error_id"] for f in r_bad_rec["findings"]}
            self.assertIn(pce.ERR_RECEIPT_NONPASSING, err_ids)
            self.assertIn(pce.ERR_INPUT_INVALID, err_ids)

            # 7. Non-dict registry JSON must emit explicit ERR_REGISTRY_UNAVAILABLE finding (never empty findings).
            bad_reg_root = Path(td) / "bad_reg"
            (bad_reg_root / "architecture").mkdir(parents=True)
            for name in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
                (bad_reg_root / "architecture" / name).write_text("[]\n", encoding="utf-8")
            r_bad_reg = pce.evaluate_manifest(manifest, root=bad_reg_root, authority=auth)
            self.assertFalse(r_bad_reg["ok"])
            self.assertGreaterEqual(len(r_bad_reg["findings"]), 3)
            self.assertIn(pce.ERR_REGISTRY_UNAVAILABLE, {f["error_id"] for f in r_bad_reg["findings"]})

            # 8. Symlinked evaluation bundle file refused by verify_evaluation_bundle.
            real_bdir = Path(td) / "real_b"
            sym_bdir = Path(td) / "sym_b"
            sym_bdir.mkdir()
            pce.write_evaluation_bundle(real_bdir, r_unp)
            (sym_bdir / "public_claim_evaluation.json").symlink_to(real_bdir / "public_claim_evaluation.json")
            ver_sym = pce.verify_evaluation_bundle(sym_bdir)
            self.assertFalse(ver_sym["ok"])
            self.assertEqual(ver_sym["state"], "verification_failed")

            # 9. Symlinked registries/ directory fails closed with ERR_REGISTRY_UNAVAILABLE.
            real_reg = Path(td) / "real_registries"
            real_reg.mkdir()
            (root / "registries").symlink_to(real_reg)
            r_sym_reg = pce.evaluate_manifest(manifest, root=root, authority=auth)
            self.assertFalse(r_sym_reg["ok"])
            self.assertIn(pce.ERR_REGISTRY_UNAVAILABLE, {f["error_id"] for f in r_sym_reg["findings"]})
            (root / "registries").unlink()


if __name__ == "__main__":
    unittest.main()
