"""Deterministic unit, canary auto-rollback, preserve/delete uninstall, and fault tests for DOC-020."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import install_lifecycle_qualify as ilq  # noqa: E402
import signed_updates_lifecycle as sul  # noqa: E402


class TestDoc020InstallLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        keys = self.tmp / "keys"
        self.s1_sec, self.s1_pub = sul.generate_minisign_keypair(keys, "s1")
        self.s2_sec, self.s2_pub = sul.generate_minisign_keypair(keys, "s2")
        self.trusted = {"signer:1": self.s1_pub, "signer:2": self.s2_pub}
        self.now = 1_800_000_000
        self.lock_digest = sul.sha256_prefixed(b"lock-doc020")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_manifest(self, gen: int, payload: bytes, release_id: str | None = None) -> dict[str, object]:
        return sul.build_signed_update_manifest(
            release_id=release_id or f"fss-0.2.{gen}",
            generation=gen,
            builder_identity="builder:host",
            channel="stable",
            profile="edge-gpu",
            target_triple="linux-x86_64",
            target_matrix=list(ilq.CLAIMED_PLATFORMS),
            source_commit="0123456789abcdef0123456789abcdef01234567",
            cargo_lock_digest=self.lock_digest,
            sbom_digest=sul.sha256_prefixed(b"sbom"),
            license_inventory_digest=sul.sha256_prefixed(b"lic"),
            model_manifest_digest=sul.sha256_prefixed(f"model-{gen}".encode()),
            calibration_digest=sul.sha256_prefixed(b"calib"),
            device_compat_digest=sul.sha256_prefixed(b"compat"),
            schema_registry_digest=sul.sha256_prefixed(f"schema-{gen}".encode()),
            qualification_receipt_digest=sul.sha256_prefixed(b"ql"),
            binary_payload_digest=sul.sha256_prefixed(payload),
            not_before_epoch_s=self.now - 300,
            expires_epoch_s=self.now + 3600,
            signers=[("signer:1", self.s1_sec), ("signer:2", self.s2_sec)],
        )

    def test_reinstall_conflict_cancellation_and_canary_mask_regression(self) -> None:
        ctrl = sul.SignedUpdateController(
            state_dir=self.tmp / "state",
            expected_target="linux-x86_64",
            expected_profile="edge-gpu",
            expected_channel="stable",
            trusted_signers=self.trusted,
            signature_threshold=2,
            expected_cargo_lock_digest=self.lock_digest,
        )
        inst = ilq.LifecycleInstaller(self.tmp / "home", ctrl)

        b1, b1_alt, b2 = b"bin-1", b"bin-1-alt", b"bin-2-canary"
        m1 = self._make_manifest(1, b1)
        m1_alt = self._make_manifest(1, b1_alt, release_id="fss-0.2.1-tamper")
        m2 = self._make_manifest(2, b2)

        # Cancelled install mutates nothing.
        r_can = inst.install_or_upgrade(
            manifest=m1, payload_bytes=b1, target_schema_version=1, trusted_now_epoch_s=self.now, cancelled=True
        )
        self.assertEqual(r_can["errorCode"], "ERR-CANCELLED-DRAINED-001")
        self.assertIsNone(inst.installed_generation)

        # Clean install + conflicting digest under same gen fails closed.
        r1 = inst.install_or_upgrade(manifest=m1, payload_bytes=b1, target_schema_version=1, trusted_now_epoch_s=self.now)
        self.assertEqual(r1["status"], "installed")
        r_conf = inst.install_or_upgrade(manifest=m1_alt, payload_bytes=b1_alt, target_schema_version=1, trusted_now_epoch_s=self.now)
        self.assertEqual(r_conf["errorCode"], "ERR-REINSTALL-DIGEST-CONFLICT-001")

        # Upgrade to canary gen 2 -> privacy mask regression triggers auto-rollback + quarantine!
        r2 = inst.install_or_upgrade(manifest=m2, payload_bytes=b2, target_schema_version=2, trusted_now_epoch_s=self.now)
        self.assertEqual(r2["status"], "upgraded")
        r_rb = inst.canary_probe_and_auto_rollback(
            canary_generation=2,
            fallback_generation=1,
            health_probe={"errorRateBps": 0, "maxErrorRateBps": 50, "privacyMasksIntact": False, "coverageWitnessValid": True},
            emergency_auth_digest=sul.sha256_prefixed(b"canary-policy"),
        )
        self.assertEqual(r_rb["status"], "canary_auto_rolled_back")
        self.assertEqual(inst.installed_generation, 1)
        self.assertIn(2, ctrl.quarantined_generations)

        # Invalid uninstall mode refused.
        self.assertEqual(inst.uninstall(mode="wipe_everything")["errorCode"], "ERR-INVALID-UNINSTALL-MODE-001")

    def test_end_to_end_doc_020_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = ilq.run_doc_020_qualification(REPO_ROOT, pathlib.Path(out), verify_rust=False)
            self.assertTrue(report["allPassed"])
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(len(records), 10)
            self.assertEqual(set(report["platformMatrix"].keys()), set(ilq.CLAIMED_PLATFORMS))


if __name__ == "__main__":
    unittest.main()
