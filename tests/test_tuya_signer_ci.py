#!/usr/bin/env python3
"""Tests for fss-tuya-signer-ci-po1ve: reproducible Dockerized Tuya signer + golden/negative vectors."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "deliverables" / "scripts"
VECTORS_PATH = REPO_ROOT / "deliverables" / "tuya_sign_vectors.json"
DOCKERFILE_PATH = REPO_ROOT / "tools" / "thing-sign" / "Dockerfile.jvm"
RUNBOOK_PATH = REPO_ROOT / "docs" / "exploit" / "tuya-fresh-registration-runbook.md"

sys.path.insert(0, str(SCRIPTS_DIR))
import test_tuya_sign as runner  # noqa: E402
import tuya_thing_sign as tts  # noqa: E402


class TestTuyaSignerContract(unittest.TestCase):
    """Offline deterministic contract tests (zero Docker required)."""

    def test_dockerfile_pinned_digest_and_oci_platform_labels(self) -> None:
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertIn("eclipse-temurin:21-jdk-alpine@sha256:", text)
        self.assertIn('fss.platform_lock="linux/arm64"', text)
        self.assertIn('fss.native_lib="libthing_security.so"', text)
        self.assertIn('fss.native_lib_arch="arm64-v8a"', text)
        # Immutable baked defaults in /w/cfg so bind-mounting /data never relies on host state
        self.assertIn("COPY in.txt seed.txt appid.txt cert.der /w/cfg/", text)

    def test_vectors_schema_count_and_canonical_roundtrip(self) -> None:
        doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema"], "fss.tuya_sign_vectors.v1")
        self.assertGreaterEqual(len(doc["golden"]), 3)
        self.assertGreaterEqual(len(doc["negative"]), 2)
        for vec in doc["golden"]:
            self.assertTrue(vec.get("provenance"), f"missing provenance on {vec['name']}")
            if "request_map" in vec and "canonical" in vec:
                self.assertEqual(
                    tts.canonical(vec["request_map"]),
                    vec["canonical"],
                    f"canonical mismatch for {vec['name']}",
                )

    def test_gateway_error_classification_distinguishes_burned_reg_from_bad_sign(self) -> None:
        burned = tts.classify_gateway_response({
            "success": False,
            "errorCode": "ILLEGAL_CLIENT_ID",
            "status": "error",
            "errorMsg": "Invalid client;No access",
        })
        self.assertEqual(burned["classification"], "burned_registration_not_sign_error")
        self.assertTrue(burned["registration_burned"])

        bad_sign = tts.classify_gateway_response({
            "success": False,
            "errorCode": "SING_VALIDATE_FALED",
            "status": "error",
            "errorMsg": "sign validate failed",
        })
        self.assertEqual(bad_sign["classification"], "signing_mismatch")
        self.assertFalse(bad_sign["registration_burned"])
        self.assertFalse(bad_sign["sign_valid"])

        ok = tts.classify_gateway_response({"success": True, "result": {"access_token": "x"}})
        self.assertEqual(ok["classification"], "ok")
        self.assertTrue(ok["sign_valid"])

    def test_runbook_exists_and_references_canonical_image_and_recovery(self) -> None:
        text = RUNBOOK_PATH.read_text(encoding="utf-8")
        self.assertIn("ILLEGAL_CLIENT_ID", text)
        self.assertIn("iot.tuya.com", text)
        self.assertIn("Dockerfile.jvm", text)
        self.assertIn("test_tuya_sign.py", text)

    def test_aosu_tuya_api_honors_fss_sign_overrides_and_diagnoses_errors(self) -> None:
        import io
        from unittest import mock
        import aosu_tuya_api as ata  # noqa: E402

        captured_calls: list[dict] = []

        def fake_docker_run(extra_args, **kwargs):
            captured_calls.append({"extra": list(extra_args), **kwargs})
            if extra_args and "chkey" in extra_args:
                return subprocess.CompletedProcess([], 0, "", "CHKEY=fakechkey\n")
            if extra_args and "enc" in extra_args:
                return subprocess.CompletedProcess([], 0, "", "KEY=" + "11" * 16 + "\n")
            return subprocess.CompletedProcess([], 0, "", "RESULT=" + "ab" * 32 + "\n")

        env_patch = {
            "FSS_SIGN_APPID": "fresh_app_id_123",
            "FSS_SIGN_SEED": "fresh_secret_456",
            "FSS_SIGN_PACKAGE": "com.example.test",
            "PLAIN": "1",
        }
        ata._CHKEY_CACHE.clear()
        with mock.patch.dict(os.environ, env_patch, clear=False):
            with mock.patch.object(tts, "_docker_run", side_effect=fake_docker_run):
                req = ata.build("thing.m.device.key.get", {"gwId": "dev1"})

        self.assertEqual(req["clientId"], "fresh_app_id_123")
        self.assertEqual(req["ttid"], "android")
        self.assertEqual(req["bundleId"], "com.glazero.android")
        self.assertEqual(req["lang"], "en_US")
        self.assertTrue(captured_calls)
        for call in captured_calls:
            self.assertEqual(call["appid_override"], "fresh_app_id_123")
            self.assertEqual(call["seed_override"], "fresh_secret_456")
            self.assertEqual(call["package_override"], "com.example.test")

        # Gateway ILLEGAL_CLIENT_ID must return exit 1 and emit structured burned_registration diagnosis
        err_buf = io.StringIO()
        with mock.patch.object(ata, "build", return_value={"sign": "deadbeef"}):
            with mock.patch.object(
                ata,
                "post",
                return_value={"success": False, "errorCode": "ILLEGAL_CLIENT_ID", "errorMsg": "Invalid client"},
            ):
                with mock.patch.object(sys, "stderr", err_buf):
                    rc = ata.main(["call", "thing.m.device.key.get", "{}"])
        self.assertEqual(rc, 1)
        self.assertIn("burned_registration_not_sign_error", err_buf.getvalue())
        self.assertEqual(ata.main(["keyget"]), 2)
        self.assertEqual(ata.main(["call", "--sid"]), 2)


class TestTuyaSignerLiveDocker(unittest.TestCase):
    """Live Docker integration tests against the cleanly built fss-jvm image."""

    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("docker"):
            raise unittest.SkipTest("docker binary not available")
        img = os.environ.get("FSS_SIGN_IMAGE", "fss-jvm")
        r = subprocess.run(
            ["docker", "image", "inspect", img],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if r.returncode != 0:
            raise unittest.SkipTest(f"docker image {img!r} not built locally")

    def test_full_golden_and_negative_vector_suite_passes(self) -> None:
        rc = runner.main()
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
