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


if __name__ == "__main__":
    unittest.main()
