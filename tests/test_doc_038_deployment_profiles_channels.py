"""Deterministic unit, differential cross-profile parity, and channel-promotion fault tests for DOC-038."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import deployment_profiles_channels as dpc  # noqa: E402


class TestDoc038DeploymentProfilesAndChannels(unittest.TestCase):
    def setUp(self) -> None:
        self.lanes = dpc.load_registered_qualification_lanes(REPO_ROOT)
        self.profiles = dpc.canonical_profile_specs()
        self.channels = dpc.canonical_channel_specs()

    def test_profile_and_channel_schema_validation_and_fork_rejection(self) -> None:
        self.assertEqual(tuple(self.profiles.keys()), dpc.DEPLOYMENT_PROFILES)
        self.assertEqual(tuple(self.channels.keys()), dpc.RELEASE_CHANNELS)
        for spec in self.profiles.values():
            ok, errs = dpc.validate_profile(spec, self.lanes)
            self.assertTrue(ok, f"unexpected profile errors: {errs}")
        for spec in self.channels.values():
            ok, errs = dpc.validate_channel(spec, self.lanes)
            self.assertTrue(ok, f"unexpected channel errors: {errs}")

        # Unknown profile rejected.
        ok, errs = dpc.validate_profile({**self.profiles["edge-lite"], "profileId": "cloud-magic"}, self.lanes)
        self.assertFalse(ok)
        self.assertTrue(any("ERR-UNKNOWN-PROFILE" in e for e in errs))

        # Semantically divergent profile (e.g. runtime model download or canary weakening) rejected.
        forked = dict(self.profiles["edge-gpu"])
        forked["semanticCore"] = {**dpc.INVARIANT_SEMANTIC_CORE, "runtimeModelDownloadAllowed": True}
        ok, errs = dpc.validate_profile(forked, self.lanes)
        self.assertFalse(ok)
        self.assertTrue(any("ERR-SEMANTIC-FORK-DETECTED" in e for e in errs))

        # Split-gpu remote executor carrying effect authority rejected.
        bad_split = dict(self.profiles["split-gpu"])
        bad_split["remoteExecutorConstraints"] = {
            **self.profiles["split-gpu"]["remoteExecutorConstraints"],
            "carriesEffectAuthority": True,
        }
        ok, errs = dpc.validate_profile(bad_split, self.lanes)
        self.assertFalse(ok)
        self.assertTrue(any("ERR-ATP-EFFECT-AUTHORITY-FORBIDDEN" in e for e in errs))

        # Channel semantic relaxation rejected.
        bad_canary = {**self.channels["canary"], "allowsSemanticRelaxation": True}
        ok, errs = dpc.validate_channel(bad_canary, self.lanes)
        self.assertFalse(ok)
        self.assertTrue(any("ERR-CHANNEL-SEMANTIC-RELAXATION-FORBIDDEN" in e for e in errs))

    def test_differential_replay_across_all_five_profiles_has_zero_semantic_drift(self) -> None:
        fixture = {
            "siteId": "site:differential-01",
            "anchor": {"siteLineage": "site:differential-01", "ledgerEpoch": 2, "commitSeq": 19},
            "maxPrivacyClass": "P2",
            "privacyMasks": ["mask:b", "mask:a"],
            "coverageComplete": True,
            "coverageWitnessDigest": dpc.sha256_prefixed(b"cw-19"),
            "facts": [
                {"factId": "fact:2", "state": "known", "provenance": "observed"},
                {"factId": "fact:1", "state": "known", "provenance": "observed"},
            ],
            "uncertainties": [],
            "protectedResiduals": [],
        }
        baseline = dpc.replay_evidence_on_profile(self.profiles["edge-lite"], fixture)
        for pid, spec in self.profiles.items():
            rep = dpc.replay_evidence_on_profile(spec, fixture)
            self.assertEqual(rep["status"], "completed")
            self.assertEqual(
                rep["semanticInvariants"],
                baseline["semanticInvariants"],
                f"semantic invariant mismatch on profile {pid}",
            )

        # Permuting input facts/masks yields identical digests.
        permuted = {
            **fixture,
            "privacyMasks": ["mask:a", "mask:b"],
            "facts": list(reversed(fixture["facts"])),
        }
        rep_perm = dpc.replay_evidence_on_profile(self.profiles["edge-gpu"], permuted)
        self.assertEqual(rep_perm["semanticInvariants"], baseline["semanticInvariants"])

    def test_split_loss_archive_effect_denial_and_lab_credential_isolation(self) -> None:
        fixture = {
            "siteId": "site:fault-01",
            "anchor": {"siteLineage": "site:fault-01", "ledgerEpoch": 1, "commitSeq": 5},
            "maxPrivacyClass": "P1",
            "privacyMasks": ["mask:street"],
            "coverageComplete": False,
            "coverageWitnessDigest": dpc.sha256_prefixed(b"cw-5"),
            "facts": [{"factId": "fact:a", "state": "estimated", "provenance": "derived"}],
            "uncertainties": [{"dimensionId": "dim:gap", "state": "not_observable"}],
            "protectedResiduals": ["world:residual:uncertified-absence"],
        }
        nominal = dpc.replay_evidence_on_profile(self.profiles["split-gpu"], fixture)
        degraded = dpc.replay_evidence_on_profile(
            self.profiles["split-gpu"], fixture, split_connectivity_lost=True
        )
        self.assertEqual(degraded["semanticInvariants"], nominal["semanticInvariants"])
        self.assertIn("split_connectivity_lost", degraded["costAndDegradation"]["degradationMode"])

        arch_err = dpc.replay_evidence_on_profile(
            self.profiles["archive-only"], fixture, request_effect_commit=True
        )
        self.assertEqual(arch_err["errorCode"], "ERR-ARCHIVE-ONLY-EFFECT-DENIED-001")

        lab_err = dpc.replay_evidence_on_profile(
            self.profiles["lab"], fixture, ambient_prod_secret_present=True
        )
        self.assertEqual(lab_err["errorCode"], "ERR-LAB-CREDENTIAL-ISOLATION-001")

    def test_channel_promotion_expiry_revocation_anti_rollback_and_partial_pub(self) -> None:
        ctrl = dpc.ChannelPromotionController(self.lanes)
        now_s = 1_800_000_000
        art2 = dpc.sha256_prefixed(b"art-2")
        art3 = dpc.sha256_prefixed(b"art-3")

        # Expired proof refused.
        r_exp = ctrl.promote(
            target_channel="lab", target_profile="edge-lite", generation=2, artifact_digest=art2,
            passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"},
            proof_expires_epoch_s=now_s - 1, now_epoch_s=now_s,
            complete_native_matrix=False, rollback_plan_digest=None,
        )
        self.assertEqual(r_exp["errorCode"], "ERR-STALE-QUALIFICATION-001")

        # Lab profile blocked from canary/stable.
        r_lab_prod = ctrl.promote(
            target_channel="canary", target_profile="lab", generation=2, artifact_digest=art2,
            passed_lanes=self.lanes, proof_expires_epoch_s=now_s + 3600, now_epoch_s=now_s,
            complete_native_matrix=True, rollback_plan_digest=dpc.sha256_prefixed(b"rb"),
        )
        self.assertEqual(r_lab_prod["errorCode"], "ERR-LAB-NOT-PRODUCTION-CHANNEL-001")

        # Revoked artifact refused.
        ctrl.revoke_artifact(art2)
        r_rev = ctrl.promote(
            target_channel="lab", target_profile="edge-lite", generation=2, artifact_digest=art2,
            passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"},
            proof_expires_epoch_s=now_s + 3600, now_epoch_s=now_s,
            complete_native_matrix=False, rollback_plan_digest=None,
        )
        self.assertEqual(r_rev["errorCode"], "ERR-REVOKED-ARTIFACT-001")

        # Valid lab promotion then anti-rollback refusal for generation 1.
        r_ok = ctrl.promote(
            target_channel="lab", target_profile="edge-lite", generation=3, artifact_digest=art3,
            passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"},
            proof_expires_epoch_s=now_s + 3600, now_epoch_s=now_s,
            complete_native_matrix=False, rollback_plan_digest=None,
        )
        self.assertEqual(r_ok["status"], "promoted")
        r_old = ctrl.promote(
            target_channel="lab", target_profile="edge-lite", generation=2,
            artifact_digest=dpc.sha256_prefixed(b"art-old"),
            passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"},
            proof_expires_epoch_s=now_s + 3600, now_epoch_s=now_s,
            complete_native_matrix=False, rollback_plan_digest=None,
        )
        self.assertEqual(r_old["errorCode"], "ERR-ANTI-ROLLBACK-VIOLATION-001")

    def test_end_to_end_qualification_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report, records = dpc.run_doc_038_qualification(REPO_ROOT, pathlib.Path(tmp))
            self.assertTrue(report["differentialParityProven"])
            self.assertEqual(len(records), 13)
            self.assertEqual(report["stableSupportClaim"]["channel"], "stable")


if __name__ == "__main__":
    unittest.main()
