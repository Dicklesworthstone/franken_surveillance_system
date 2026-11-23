#!/usr/bin/env python3
"""Verify that all implemented QL-* lanes under scripts/lanes/ are wired into scripts/qualify.sh
and that scripts/qualify.sh preserves fail-closed CLI validation and retained lane bundles."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
QUALIFY_SH = REPO_ROOT / "scripts" / "qualify.sh"

WIRED_LANES: tuple[tuple[str, str, str, str], ...] = (
    ("custody", "scripts/lanes/custody.sh", "FSS_CUSTODY_BUNDLE_DIR", "QL-RELEASE-001"),
    ("security", "scripts/lanes/security.sh", "FSS_SECURITY_BUNDLE_DIR", "QL-PRIVACY-001"),
    ("perf", "scripts/lanes/perf.sh", "FSS_PERF_BUNDLE_DIR", "QL-RUST-001"),
    ("reference", "scripts/lanes/reference.sh", "FSS_REFERENCE_BUNDLE_DIR", "QL-LAB-001"),
    ("native", "scripts/lanes/native.sh", "FSS_NATIVE_BUNDLE_DIR", "QL-RELEASE-001"),
    ("linux-native", "scripts/lanes/linux_native.sh", "FSS_LINUX_NATIVE_BUNDLE_DIR", "QL-LINUX-001"),
    ("macos-native", "scripts/lanes/macos_native.sh", "FSS_MACOS_NATIVE_BUNDLE_DIR", "QL-MACOS-001"),
    ("windows-native", "scripts/lanes/windows_native.sh", "FSS_WINDOWS_NATIVE_BUNDLE_DIR", "QL-WINDOWS-001"),
)


class TestQualifyLaneWiring(unittest.TestCase):
    def test_shell_syntax_qualify_and_wired_lanes(self) -> None:
        scripts = [str(QUALIFY_SH), *(str(REPO_ROOT / rel) for _, rel, _, _ in WIRED_LANES)]
        p = subprocess.run(["bash", "-n", *scripts], capture_output=True, text=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def test_help_advertises_all_wired_lanes_and_unknown_lane_fails_closed(self) -> None:
        p_help = subprocess.run(["bash", str(QUALIFY_SH), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(p_help.returncode, 0, p_help.stderr)
        combined = p_help.stdout + p_help.stderr
        for lane, rel, _, _ in WIRED_LANES:
            self.assertIn(lane, combined, f"qualify.sh --help missing lane {lane}")
            self.assertTrue((REPO_ROOT / rel).is_file(), f"missing lane script {rel}")

        p_bad = subprocess.run(["bash", str(QUALIFY_SH), "--lane", "nonexistent-lane-xyz"], capture_output=True, text=True, check=False)
        self.assertEqual(p_bad.returncode, 4, p_bad.stderr)
        p_bad_pos = subprocess.run(["bash", str(QUALIFY_SH), "nonexistent-lane-xyz"], capture_output=True, text=True, check=False)
        self.assertEqual(p_bad_pos.returncode, 4, p_bad_pos.stderr)

    def test_claim_lane_maps_hyphens_to_underscores_and_exports_bundle_env(self) -> None:
        import sys
        import tomllib
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import qualification_receipt  # noqa: E402

        lq = tomllib.loads((REPO_ROOT / "architecture" / "local_qualification.toml").read_text(encoding="utf-8"))
        declared_lanes = {row["id"] for row in lq.get("lane", []) if isinstance(row, dict) and "id" in row}
        self.assertTrue(
            set(qualification_receipt.LANE_IDS.values()).issubset(declared_lanes),
            f"undeclared lanes in LANE_IDS: {sorted(set(qualification_receipt.LANE_IDS.values()) - declared_lanes)}",
        )

        text = QUALIFY_SH.read_text(encoding="utf-8")
        self.assertIn('script_stem="${LANE//-/_}"', text)
        self.assertIn('env_var="FSS_${script_stem^^}_BUNDLE_DIR"', text)
        for lane, rel, env_var, expected_ql_id in WIRED_LANES:
            self.assertIn(lane, text)
            self.assertEqual(qualification_receipt.LANE_IDS.get(lane), expected_ql_id)
            lane_text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(env_var, lane_text, f"{rel} must honor {env_var} exported by qualify.sh")

    def test_retained_bundle_execution_for_linux_compatible_lanes(self) -> None:
        # Execute custody and reference lanes directly with retained bundle dirs to prove
        # the exact env-var handoff contract used by qualify.sh claim_lane() works end-to-end.
        for lane, rel, env_var in (
            ("custody", "scripts/lanes/custody.sh", "FSS_CUSTODY_BUNDLE_DIR"),
            ("reference", "scripts/lanes/reference.sh", "FSS_REFERENCE_BUNDLE_DIR"),
        ):
            with self.subTest(lane=lane):
                with tempfile.TemporaryDirectory(prefix=f"qualify-wire-{lane}-") as td:
                    env = dict(**__import__("os").environ, **{env_var: td})
                    p = subprocess.run(["bash", str(REPO_ROOT / rel)], env=env, capture_output=True, text=True, check=False, timeout=90)
                    self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                    receipts = list(Path(td).glob("ql_*_receipt.json"))
                    self.assertEqual(len(receipts), 1, f"expected retained receipt in {td}, got {list(Path(td).iterdir())}")

    def test_safe_bundle_path_and_ql_lane_traversal_refusal(self) -> None:
        import json
        import sys
        sys.path.insert(0, str(REPO_ROOT / "scripts"))
        import ql_custody_lane  # noqa: E402
        import qualification_receipt  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="qualify-safe-path-") as td:
            bdir = Path(td) / "bundle"
            bdir.mkdir()
            outside = Path(td) / "secret.txt"
            outside.write_text("top-secret", encoding="utf-8")
            inside = bdir / "ok.json"
            inside.write_text("{}", encoding="utf-8")
            esc_link = bdir / "escape_link.json"
            esc_link.symlink_to(outside)

            self.assertEqual(qualification_receipt.safe_bundle_path(bdir, "ok.json"), inside.resolve())
            for bad in ("", None, 42, "/etc/hosts", "../secret.txt", "a/../../secret.txt", "sub\\file", "escape_link.json"):
                self.assertIsNone(qualification_receipt.safe_bundle_path(bdir, bad), f"expected None for {bad!r}")

            # Plant a re-signed custody receipt with path traversal in eventsLog.relativePath.
            res = ql_custody_lane.run_custody_lane(REPO_ROOT, bdir, seed=20260831)
            self.assertTrue(res["ok"], res.get("findings"))
            rpath = bdir / "ql_custody_001_receipt.json"
            doc = json.loads(rpath.read_text(encoding="utf-8"))
            doc["eventsLog"]["relativePath"] = "../../etc/hosts"
            body = {k: v for k, v in doc.items() if k != "bundleDigest"}
            doc["bundleDigest"] = ql_custody_lane.sha256_bytes(ql_custody_lane.canonical_json_bytes(body))
            rpath.write_text(json.dumps(doc), encoding="utf-8")
            ver = ql_custody_lane.verify_bundle(bdir)
            self.assertFalse(ver["ok"])
            self.assertTrue(any("out-of-bundle" in f for f in ver["findings"]), ver["findings"])


if __name__ == "__main__":
    unittest.main()
