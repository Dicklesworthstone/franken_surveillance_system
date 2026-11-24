#!/usr/bin/env python3
"""Tests for owner_session_preflight.py, fleet_status.py proof parsing, and registry.yaml gen 5."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "deliverables" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import fleet_status as fs  # noqa: E402
import owner_session_preflight as osp  # noqa: E402
import registry as reg_mod  # noqa: E402
import wyze_rtsp_one_shot as wyze_watch  # noqa: E402


class TestOwnerSessionPreflight(unittest.TestCase):
    def test_registry_gen5_includes_unifi_and_wyze_watch_stays_wyze_only(self) -> None:
        reg = reg_mod.load()
        self.assertGreaterEqual(int(reg["generation"]), 5)
        ids = {c["id"] for c in reg["cameras"]}
        self.assertIn("unifi-g4-instant", ids)
        self.assertIn("wyze-39", ids)
        self.assertIn("wyze-51", ids)
        unifi = next(c for c in reg["cameras"] if c["id"] == "unifi-g4-instant")
        self.assertEqual(unifi["last_seen_ip"], "192.168.4.177")
        self.assertEqual(unifi["mac"], "58:d6:1f:b2:ba:03")

        # Crucial regression guard: adding unifi-g4-instant to registry.yaml must NOT leak into wyze_rtsp_one_shot!
        targets = wyze_watch.fleet_targets()
        self.assertIn("192.168.4.39", targets)
        self.assertIn("192.168.4.51", targets)
        self.assertNotIn("192.168.4.177", targets)

    def test_fleet_status_parses_footage_acceptance_without_falsely_marking_rooted(self) -> None:
        reg = reg_mod.load()
        proofs = fs.latest_proofs(reg["cameras"])
        self.assertTrue(proofs.get("wyze-39", {}).get("fss-footage", (False, ""))[0])
        self.assertTrue(proofs.get("wyze-51", {}).get("fss-footage", (False, ""))[0])

        # Honesty invariant: passing fss-footage MUST NOT upgrade wyze-39 to ROOTED!
        w39 = next(c for c in reg["cameras"] if c["id"] == "wyze-39")
        st = fs.camera_state(w39, {reg_mod.norm_mac(w39["mac"]): "192.168.4.39"}, proofs, {})
        self.assertEqual(st["state"], "ARMED")
        self.assertNotEqual(st["state"], "ROOTED")

    def test_owlet_capture_precondition_fails_closed_on_en1_only(self) -> None:
        bad = osp.check_owlet_capture_precondition("en1_only")
        self.assertEqual(bad["status"], "failed")
        self.assertIn("coverage_blind_to_phone_camera_unicast", bad["reason"])

        for good_mode in ("router_pcap", "adb_phone", "tap_hub"):
            ok = osp.check_owlet_capture_precondition(good_mode)
            self.assertEqual(ok["status"], "passed")

    def test_preflight_report_json_and_markdown_offline_skip_network(self) -> None:
        rep = osp.build_preflight_report(
            mac_host=None,
            owlet_capture_mode="en1_only",
            skip_network=True,
        )
        self.assertEqual(rep["schema"], "fss.owner_session_preflight.v1")
        self.assertEqual(rep["summary"]["cameras_total"], 8)
        self.assertGreaterEqual(rep["summary"]["cameras_ingesting_pure_rust"], 2)
        self.assertFalse(rep["summary"]["owlet_capture_ready"])
        cam_ids = {c["id"] for c in rep["cameras"]}
        self.assertEqual(
            cam_ids,
            {"wyze-39", "wyze-51", "unifi-g4-instant", "tapo-c460", "tapo-c660", "owlet", "yi", "aosu"},
        )
        md = osp.render_markdown(rep)
        self.assertIn("unifi-g4-instant", md)
        self.assertIn("coverage_blind_to_phone_camera_unicast", md)
        # Zero secret leaks
        raw = json.dumps(rep) + md
        for secret_tok in ("fss12345", "rgtgvk8mp8xycftdjpnjs3sfkahmkafn"):
            self.assertNotIn(secret_tok, raw)

    def test_cli_atomic_out_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "preflight.json"
            rc = osp.main(["--skip-network", "--owlet-capture-mode", "router_pcap", "--out", str(out)])
            self.assertIn(rc, (0, 1))
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(doc["summary"]["owlet_capture_ready"])

    def test_registry_mini_yaml_matches_pyyaml_exact(self) -> None:
        import yaml

        with open(reg_mod.REGISTRY, encoding="utf-8") as fh:
            want = yaml.safe_load(fh)
        got = reg_mod._mini_yaml(reg_mod.REGISTRY)
        self.assertEqual(got["generation"], want["generation"])
        self.assertEqual(len(got["cameras"]), len(want["cameras"]))
        for g_cam, w_cam in zip(got["cameras"], want["cameras"]):
            for key in ("id", "mac", "family", "model", "last_seen_ip", "vector", "dhcp_reserve"):
                self.assertEqual(g_cam.get(key), w_cam.get(key), f"mismatch on {w_cam['id']}.{key}")
            if "creds" in w_cam:
                self.assertEqual(g_cam.get("creds"), w_cam.get("creds"), f"creds mismatch on {w_cam['id']}")
        self.assertEqual(len(got.get("tombstones", [])), len(want.get("tombstones", [])))
        self.assertEqual(len(got.get("CHANGELOG", [])), len(want.get("CHANGELOG", [])))

    def test_fleet_status_post_flash_regression_and_unifi_ingesting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td)
            # Older passing post-flash receipt, followed by newer failing require_full receipt
            (pdir / "wyze39-old.json").write_text(
                json.dumps({
                    "schema": "fss.footage_acceptance.v1",
                    "camera_id": "wyze-39",
                    "recorded_at_utc": "2026-11-23T10:00:00Z",
                    "local_scope": {
                        "local_media_accepted": True,
                        "full_post_flash_accepted": True,
                        "require_full": True,
                    },
                }),
                encoding="utf-8",
            )
            (pdir / "wyze39-new-fail.json").write_text(
                json.dumps({
                    "schema": "fss.footage_acceptance.v1",
                    "camera_id": "wyze-39",
                    "recorded_at_utc": "2026-11-23T12:00:00Z",
                    "local_scope": {
                        "local_media_accepted": True,
                        "full_post_flash_accepted": False,
                        "require_full": True,
                    },
                }),
                encoding="utf-8",
            )
            (pdir / "unifi-pass.json").write_text(
                json.dumps({
                    "schema": "fss.footage_acceptance.v1",
                    "camera_id": "unifi-g4-instant",
                    "recorded_at_utc": "2026-11-23T12:00:00Z",
                    "local_scope": {
                        "local_media_accepted": True,
                        "full_post_flash_accepted": False,
                        "require_full": False,
                    },
                }),
                encoding="utf-8",
            )
            reg = reg_mod.load()
            orig_proofs = fs.PROOFS
            try:
                fs.PROOFS = str(pdir)
                proofs = fs.latest_proofs(reg["cameras"])
            finally:
                fs.PROOFS = orig_proofs
            # Newer failing post-flash receipt MUST overwrite older passing one!
            self.assertEqual(proofs["wyze-39"]["fss-post-flash"], (False, "2026-11-23T12:00:00Z"))
            # Native UniFi camera with passing fss-footage transitions to INGESTING (not ROOTED!)
            unifi = next(c for c in reg["cameras"] if c["id"] == "unifi-g4-instant")
            st = fs.camera_state(unifi, {reg_mod.norm_mac(unifi["mac"]): "192.168.4.177"}, proofs, {})
            self.assertEqual(st["state"], "INGESTING")

    def test_require_owlet_capture_flag_and_docker_timeout_guard(self) -> None:
        import subprocess
        from unittest import mock

        rc = osp.main(["--skip-network", "--owlet-capture-mode", "en1_only", "--require-owlet-capture"])
        self.assertEqual(rc, 1)

        with mock.patch.object(osp.shutil, "which", return_value="/usr/bin/docker"):
            with mock.patch.object(
                osp.subprocess, "run", side_effect=subprocess.TimeoutExpired(["docker"], 15)
            ):
                res = osp.check_docker_tuya_signer("fss-jvm")
            self.assertEqual(res["status"], "failed")
            self.assertIn("docker_error", res["reason"])

            with mock.patch.object(
                osp.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["docker"], 0, "[]", ""),
            ):
                res2 = osp.check_docker_tuya_signer("fss-jvm")
            self.assertEqual(res2["status"], "failed")
            self.assertIn("docker_inspect_parse_error", res2["reason"])


if __name__ == "__main__":
    unittest.main()
