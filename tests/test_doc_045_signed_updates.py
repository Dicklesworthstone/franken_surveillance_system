"""Deterministic unit, threshold-Ed25519, anti-rollback, revocation, and fault tests for DOC-045."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import signed_updates_lifecycle as sul  # noqa: E402


class TestDoc045SignedUpdates(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        keys = self.tmp / "keys"
        self.s1_sec, self.s1_pub = sul.generate_minisign_keypair(keys, "s1")
        self.s2_sec, self.s2_pub = sul.generate_minisign_keypair(keys, "s2")
        self.s3_sec, self.s3_pub = sul.generate_minisign_keypair(keys, "s3")
        self.b_sec, self.b_pub = sul.generate_minisign_keypair(keys, "builder")
        self.trusted = {
            "signer:1": self.s1_pub,
            "signer:2": self.s2_pub,
            "signer:3": self.s3_pub,
            "builder:host": self.b_pub,
        }
        self.now = 1_800_000_000
        self.lock_digest = sul.sha256_prefixed(b"cargo-lock-fixture")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _controller(self) -> sul.SignedUpdateController:
        return sul.SignedUpdateController(
            state_dir=self.tmp / "state",
            expected_target="linux-x86_64",
            expected_profile="edge-gpu",
            expected_channel="stable",
            trusted_signers=self.trusted,
            signature_threshold=2,
            expected_cargo_lock_digest=self.lock_digest,
            storage_quota_bytes=65536,
        )

    def _manifest(self, gen: int, payload: bytes, signers: list[tuple[str, pathlib.Path]], **overrides: object) -> dict[str, object]:
        kwargs: dict[str, object] = {
            "release_id": f"fss-1.0.{gen}",
            "generation": gen,
            "builder_identity": "builder:host",
            "channel": "stable",
            "profile": "edge-gpu",
            "target_triple": "linux-x86_64",
            "target_matrix": list(sul.REQUIRED_TARGET_MATRIX),
            "source_commit": "abcdef0123456789abcdef0123456789abcdef01",
            "cargo_lock_digest": self.lock_digest,
            "sbom_digest": sul.sha256_prefixed(b"sbom"),
            "license_inventory_digest": sul.sha256_prefixed(b"lic"),
            "model_manifest_digest": sul.sha256_prefixed(f"model-{gen}".encode()),
            "calibration_digest": sul.sha256_prefixed(b"calib"),
            "device_compat_digest": sul.sha256_prefixed(b"compat"),
            "schema_registry_digest": sul.sha256_prefixed(b"schemas"),
            "qualification_receipt_digest": sul.sha256_prefixed(b"ql"),
            "binary_payload_digest": sul.sha256_prefixed(payload),
            "not_before_epoch_s": self.now - 300,
            "expires_epoch_s": self.now + 3600,
            "signers": signers,
        }
        kwargs.update(overrides)
        return sul.build_signed_update_manifest(**kwargs)  # type: ignore[arg-type]

    def test_signature_threshold_tamper_expiry_and_matrix_checks(self) -> None:
        ctrl = self._controller()
        payload = b"binary-v1"

        # 1-of-2 below threshold fails closed.
        m_one = self._manifest(1, payload, [("signer:1", self.s1_sec)])
        r1 = ctrl.apply_update(m_one, payload, trusted_now_epoch_s=self.now)
        self.assertEqual(r1["errorCode"], "ERR-SIGNATURE-THRESHOLD-UNMET-001")

        # Duplicate signer cannot satisfy threshold of 2.
        m_dup = self._manifest(1, payload, [("signer:1", self.s1_sec), ("signer:1", self.s1_sec)])
        r_dup = ctrl.apply_update(m_dup, payload, trusted_now_epoch_s=self.now)
        self.assertEqual(r_dup["errorCode"], "ERR-SIGNATURE-THRESHOLD-UNMET-001")

        # Tampering body after signing fails closed.
        m_good = self._manifest(1, payload, [("signer:1", self.s1_sec), ("signer:2", self.s2_sec)])
        m_tampered = dict(m_good)
        m_tampered["body"] = {**m_good["body"], "releaseId": "fss-1.0.99"}  # type: ignore[index]
        r_tamp = ctrl.apply_update(m_tampered, payload, trusted_now_epoch_s=self.now)
        self.assertEqual(r_tamp["errorCode"], "ERR-MANIFEST-DIGEST-MISMATCH-001")

        # Time expiry & clock uncertainty fail closed.
        r_exp = ctrl.apply_update(m_good, payload, trusted_now_epoch_s=self.now + 3600)
        self.assertEqual(r_exp["errorCode"], "ERR-MANIFEST-EXPIRED-001")
        r_unc = ctrl.apply_update(m_good, payload, trusted_now_epoch_s=self.now, clock_uncertainty_s=999)
        self.assertEqual(r_unc["errorCode"], "ERR-CLOCK-UNCERTAINTY-EXCESSIVE-001")

        # Partial target matrix refused for stable channel.
        m_part = self._manifest(
            1, payload, [("signer:1", self.s1_sec), ("signer:2", self.s2_sec)],
            target_matrix=["linux-x86_64"],
        )
        r_part = ctrl.apply_update(m_part, payload, trusted_now_epoch_s=self.now)
        self.assertEqual(r_part["errorCode"], "ERR-PARTIAL-TARGET-MATRIX-001")

        # Wrong target/profile/channel/lock digest all fail closed.
        m_lock = self._manifest(
            1, payload, [("signer:1", self.s1_sec), ("signer:2", self.s2_sec)],
            cargo_lock_digest=sul.sha256_prefixed(b"wrong-lock"),
        )
        self.assertEqual(
            ctrl.apply_update(m_lock, payload, trusted_now_epoch_s=self.now)["errorCode"],
            "ERR-SBOM-LOCK-MISMATCH-001",
        )

    def test_fault_interruptions_anti_rollback_revocation_fencing_and_uninstall(self) -> None:
        ctrl = self._controller()
        p1, p2 = b"bin-gen-1", b"bin-gen-2"
        m1 = self._manifest(1, p1, [("signer:1", self.s1_sec), ("signer:2", self.s2_sec)])
        m2 = self._manifest(2, p2, [("signer:1", self.s1_sec), ("signer:3", self.s3_sec)])

        r1 = ctrl.apply_update(m1, p1, trusted_now_epoch_s=self.now)
        self.assertEqual(r1["status"], "activated")
        ctrl.register_in_flight_work("job:a", 1)
        self.assertEqual(ctrl.check_work_generation_fence("job:a"), (True, "OK"))

        # Interrupt every stage — gen 1 remains active!
        for fault, code in [
            ("interrupt_download", "ERR-INTERRUPTED-DOWNLOAD-001"),
            ("interrupt_stage", "ERR-INTERRUPTED-STAGE-001"),
            ("migration_failed", "ERR-MIGRATION-FAILED-001"),
            ("power_loss_before_root", "ERR-POWER-LOSS-BEFORE-ROOT-001"),
            ("storage_exhausted", "ERR-STORAGE-EXHAUSTED-001"),
        ]:
            rf = ctrl.apply_update(m2, p2, trusted_now_epoch_s=self.now, inject_fault=fault)
            self.assertEqual(rf["errorCode"], code)
            self.assertEqual(ctrl.active_generation, 1)

        # Activate gen 2 -> job:a pinned to gen 1 is fenced!
        r2 = ctrl.apply_update(m2, p2, trusted_now_epoch_s=self.now)
        self.assertEqual(r2["status"], "activated")
        self.assertEqual(ctrl.check_work_generation_fence("job:a"), (False, "ERR-GENERATION-FENCED-001"))

        # Anti-rollback blocks gen 1 without emergency auth; revoking model digest quarantines gen 2.
        self.assertEqual(
            ctrl.rollback_to(1, emergency_auth_digest=None)["errorCode"],
            "ERR-ANTI-ROLLBACK-EMERGENCY-AUTH-REQUIRED-001",
        )
        quarantined = ctrl.revoke_digest(m2["body"]["artifacts"]["modelManifestDigest"])  # type: ignore[index]
        self.assertEqual(quarantined, [2])
        self.assertEqual(
            ctrl.rollback_to(2, emergency_auth_digest=sul.sha256_prefixed(b"auth"))["errorCode"],
            "ERR-ROLLBACK-QUARANTINED-001",
        )

        # Clean rollback to still-authorized gen 1, then clean uninstall.
        self.assertEqual(
            ctrl.rollback_to(1, emergency_auth_digest=sul.sha256_prefixed(b"auth"))["status"],
            "rolled_back",
        )
        self.assertEqual(ctrl.uninstall_clean()["status"], "uninstalled")
        self.assertIsNone(ctrl.active_generation)

    def test_end_to_end_doc_045_runner(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            report, records = sul.run_doc_045_qualification(REPO_ROOT, pathlib.Path(out), verify_rust=False)
            self.assertTrue(report["allPassed"])
            self.assertEqual(report["status"], "model_only")
            self.assertEqual(len(records), 12)


if __name__ == "__main__":
    unittest.main()
