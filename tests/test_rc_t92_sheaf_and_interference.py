#!/usr/bin/env python3
"""RC-T92 Python Proof Suite: 6-Section Sheaf H^1 Overlap Checker & Planted 1-Cocycle Negative Controls.

Exercises `scripts/sheaf_audit.py` on:
1. Converged workspace baseline -> `h1_obstructions == []`, exit 0.
2. Planted 1-cocycle negative controls in isolated temp copies (ZERO git worktrees!):
   (a) U1 \\ U2 hidden MCP intent injected into fss_mcp handler without schema registration;
   (b) U3 \\ U4 unregistered compact wire field emitted by compact_envelope.rs;
   (c) U4 franken_imports.json vs registries/IMPORTS.md status mismatch + censused drift;
   (d) U5 capability drift between capabilities_witness.rs and website/public/capabilities.json;
   (e) U5/U6 unbacked qualified promotion + badge_summary count mismatch;
   (f) U6 absent MANIFEST.sha256 & git-indexed path on disk.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHEAF_SCRIPT = ROOT / "scripts/sheaf_audit.py"

RELEVANT_FILES = [
    "crates/fss-cli/src/query_cmd/ops_targets/intents.rs",
    "crates/fss-cli/src/bin/fss_mcp/control.rs",
    "crates/fss-cli/src/bin/fss_mcp/ops.rs",
    "crates/fss-cli/src/compact_envelope.rs",
    "crates/fss-cli/src/capabilities_witness.rs",
    "crates/fss-core/src/build_provenance.rs",
    "schemas/agent_response_envelope.v1.json",
    "schemas/agent_response_compact_envelope.v1.json",
    "architecture/agent_operations.json",
    "architecture/franken_imports.json",
    "registries/IMPORTS.md",
    "website/public/capabilities.json",
    "scripts/package_cli.py",
    "scripts/tree_admission_check.py",
]


def _make_isolated_copy(td: Path) -> Path:
    """Creates a minimal isolated temp copy of the 6 sheaf cover surfaces (no git worktree)."""
    for rel in RELEVANT_FILES:
        src = ROOT / rel
        if src.is_file():
            dst = td / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    # Copy any remaining files in crates/fss-cli/src/bin/fss_mcp/
    mcp_src = ROOT / "crates/fss-cli/src/bin/fss_mcp"
    if mcp_src.is_dir():
        for p in mcp_src.rglob("*.rs"):
            rel = p.relative_to(ROOT)
            dst = td / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
    return td


def _run_sheaf(root: Path, check_git_index: bool = False) -> tuple[int, dict]:
    cmd = [sys.executable, str(SHEAF_SCRIPT), "--root", str(root), "--json"]
    if check_git_index:
        cmd.append("--check-git-index")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    report = json.loads(proc.stdout)
    return proc.returncode, report


class TestSheafH1ContractAudit(unittest.TestCase):
    def test_1_clean_baseline_zero_h1_obstructions(self) -> None:
        rc, report = _run_sheaf(ROOT, check_git_index=False)
        self.assertEqual(rc, 0, f"expected clean sheaf baseline, got: {report}")
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["h1_obstructions"], [])
        self.assertEqual(report["sections"], ["U1", "U2", "U3", "U4", "U5", "U6"])

    def test_2a_planted_cocycle_u1_minus_u2_hidden_mcp_intent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sheaf-u1u2-") as td_str:
            td = _make_isolated_copy(Path(td_str))
            ctrl = td / "crates/fss-cli/src/bin/fss_mcp/control.rs"
            ctrl.write_text(
                ctrl.read_text(encoding="utf-8")
                + '\nconst SHEAF_U1_HIDDEN_INTENT: &str = "secret_unadvertised_intent";\n',
                encoding="utf-8",
            )
            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            self.assertTrue(
                any(
                    ob["u_i"] == "U1"
                    and ob["u_j"] == "U2"
                    and ob["key"] == "mcp_intent:secret_unadvertised_intent"
                    for ob in report["h1_obstructions"]
                ),
                f"expected U1<->U2 obstruction, got: {report['h1_obstructions']}",
            )

    def test_2b_planted_cocycle_u3_minus_u4_unregistered_compact_wire_field(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sheaf-u3u4-") as td_str:
            td = _make_isolated_copy(Path(td_str))
            compact = td / "crates/fss-cli/src/compact_envelope.rs"
            compact.write_text(
                compact.read_text(encoding="utf-8")
                + '\nconst SHEAF_U3_COMPACT_FIELD: &str = "unregisteredShadowField";\n',
                encoding="utf-8",
            )
            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            self.assertTrue(
                any(
                    ob["u_i"] == "U3"
                    and ob["u_j"] == "U4"
                    and ob["key"] == "compact_wire_field:unregisteredShadowField"
                    for ob in report["h1_obstructions"]
                ),
                f"expected U3<->U4 obstruction, got: {report['h1_obstructions']}",
            )

    def test_2c_planted_cocycle_u4_franken_imports_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sheaf-u4-") as td_str:
            td = _make_isolated_copy(Path(td_str))
            imp_path = td / "architecture/franken_imports.json"
            doc = json.loads(imp_path.read_text(encoding="utf-8"))
            doc["imports"][5]["status"] = "censused"
            imp_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            self.assertTrue(
                any(
                    ob["u_i"] == "U4" and ob["key"].startswith("franken_import:")
                    for ob in report["h1_obstructions"]
                ),
                f"expected U4 import drift obstruction, got: {report['h1_obstructions']}",
            )

    def test_2d_planted_cocycle_u5_capability_drift_and_badge_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sheaf-u5-") as td_str:
            td = _make_isolated_copy(Path(td_str))
            cap_path = td / "website/public/capabilities.json"
            doc = json.loads(cap_path.read_text(encoding="utf-8"))
            doc["capabilities"]["not_implemented"].append("h265_main10_rext")
            doc["capabilities"]["qualified"].append("fake_promoted_cap")
            cap_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            keys = {ob["key"] for ob in report["h1_obstructions"]}
            self.assertIn("capability:h265_main10_rext", keys)
            self.assertIn("capabilities:unbacked_qualified_promotion", keys)
            self.assertIn("badge_summary:not_implemented_count", keys)

    def test_2e_planted_cocycle_u6_absent_manifest_and_indexed_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sheaf-u6-") as td_str:
            td = _make_isolated_copy(Path(td_str))
            # Create a MANIFEST.sha256 referencing a file that is absent on disk.
            (td / "MANIFEST.sha256").write_text(
                "0" * 64 + "  missing_phantom_file.txt\n",
                encoding="utf-8",
            )
            rc, report = _run_sheaf(td, check_git_index=True)
            self.assertNotEqual(rc, 0)
            self.assertTrue(
                any(
                    ob["u_i"] == "U6" and ob["key"] == "manifest_absent:missing_phantom_file.txt"
                    for ob in report["h1_obstructions"]
                ),
                f"expected U6 manifest obstruction, got: {report['h1_obstructions']}",
            )

            # Also verify isolated git repo with an absent indexed file fails closed.
            subprocess.run(["git", "init", "-q"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=td, check=True)
            ghost = td / "tracked_then_deleted.txt"
            ghost.write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked_then_deleted.txt"], cwd=td, check=True)
            ghost.unlink()
            (td / "MANIFEST.sha256").unlink()
            rc2, report2 = _run_sheaf(td, check_git_index=True)
            self.assertNotEqual(rc2, 0)
            self.assertTrue(
                any(
                    ob["u_i"] == "U6" and ob["key"] == "git_index_absent:tracked_then_deleted.txt"
                    for ob in report2["h1_obstructions"]
                ),
                f"expected U6 git index obstruction, got: {report2['h1_obstructions']}",
            )

    def test_7_planted_u5_cross_tier_swap_equal_union_and_counts_detected(self) -> None:
        """Swapping an implemented ID and a partial ID (keeping counts and union identical) MUST fail closed."""
        with tempfile.TemporaryDirectory() as tmp:
            td = _make_isolated_copy(Path(tmp))
            cap_path = td / "website/public/capabilities.json"
            doc = json.loads(cap_path.read_text(encoding="utf-8"))
            impl = doc["capabilities"]["implemented"]
            partial = doc["capabilities"]["partial"]
            impl_id = "affine_budget_conservation_monoid:9d_double_entry_escrow"
            partial_id = "camera_pose_and_localization:site_calibration_cli_from_owner_correspondences_or_loose_jpeg_frames"
            self.assertIn(impl_id, impl)
            self.assertIn(partial_id, partial)
            impl.remove(impl_id)
            partial.remove(partial_id)
            impl.append(partial_id)
            partial.append(impl_id)
            impl.sort()
            partial.sort()
            cap_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            keys = {ob["key"] for ob in report["h1_obstructions"]}
            self.assertIn("capabilities:tier_drift:implemented", keys, f"got: {report['h1_obstructions']}")
            self.assertIn("capabilities:tier_drift:partial", keys, f"got: {report['h1_obstructions']}")

    def test_8_unparseable_plan_intent_registry_fails_closed_without_fallback(self) -> None:
        """Blanking PlanIntentId/CommitIntentId arms in intents.rs MUST emit an obstruction instead of using a fallback list."""
        with tempfile.TemporaryDirectory() as tmp:
            td = _make_isolated_copy(Path(tmp))
            intents_path = td / "crates/fss-cli/src/query_cmd/ops_targets/intents.rs"
            intents_path.write_text("// intentionally emptied registry\n", encoding="utf-8")

            rc, report = _run_sheaf(td)
            self.assertNotEqual(rc, 0)
            keys = {ob["key"] for ob in report["h1_obstructions"]}
            self.assertIn("plan_intent_registry_unparseable", keys, f"got: {report['h1_obstructions']}")


if __name__ == "__main__":
    unittest.main()
