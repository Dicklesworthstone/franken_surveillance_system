#!/usr/bin/env python3
"""tests/test_gate000_declaration_constitution.py — Unit, exhaustive namespace
grammar, duplicate-collision, anti-leakage, source-mutation, operation-cost,
and standalone verification tests for `fss-x4a.1.25` (GATE-000).
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import gate000_declaration_constitution as g0  # noqa: E402


class TestGate000DeclarationConstitution(unittest.TestCase):
    def test_live_declaration_constitution_and_standalone_verification(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-g0-decl-") as td:
            bdir = Path(td) / "bundle"
            fixed_now = dt.datetime(2026, 8, 31, 12, 0, 0, tzinfo=dt.timezone.utc)
            res = g0.run_gate000_declaration_proof(
                REPO_ROOT, bdir, seed=20260831, expiry_hours=24, now_utc=fixed_now
            )
            self.assertTrue(res["ok"], res.get("validation", {}).get("findings"))
            val = res["validation"]
            # Must recompute dynamic counts and include variable-width NS-* scenarios!
            self.assertGreaterEqual(val["perFamilyUniqueCounts"].get("NS", 0), 10)
            self.assertGreater(val["totalUniqueCanonicalIds"], 500)
            # Must distinguish definitions, references, aliases, and tombstones.
            kinds = val["occurrenceKindCounts"]
            self.assertGreater(kinds.get("definition", 0), 0)
            self.assertGreater(kinds.get("reference", 0), 0)
            self.assertGreater(kinds.get("alias", 0), 0)
            # Non-completion guarantee: declaration NEVER claims implementation/qualification/release.
            mstates = val["maturityStates"]
            self.assertGreater(mstates["declared"], 500)
            self.assertEqual(mstates["implemented"], 0)
            self.assertEqual(mstates["narrowly_qualified"], 0)
            self.assertEqual(mstates["released"], 0)
            # Operation-cost vector present and offline (networkBytes == 0).
            self.assertEqual(res["operationCost"]["networkBytes"], 0)
            self.assertGreater(res["operationCost"]["ioBytesRead"], 0)

            ver = g0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=1))
            self.assertTrue(ver["ok"], ver)
            self.assertFalse(g0.verify_bundle(bdir, now_utc=fixed_now + dt.timedelta(hours=25))["ok"])

    def test_negative_fixtures_preserve_all_blockers(self) -> None:
        # Inject synthetic doc with colliding duplicate definitions AND later-stage GATE-000 leakage AND source mutation!
        dup_doc = (
            "## GOAL-999 — Original meaning\n"
            "Some text referencing NS-1 and NS-15.\n"
            "## GOAL-999 — Conflicting second meaning\n"
        )
        val = g0.validate_declaration_corpus(
            REPO_ROOT,
            declared_gate000_prereqs=["REG-CROSS-REGISTRY-001", "WP-190", "FSS-250"],
            simulate_source_mutation=True,
            extra_documents={"synthetic_conflict.md": dup_doc},
            run_external_checkers=False,
        )
        self.assertFalse(val["ok"])
        codes = {f["code"] for f in val["findings"]}
        # Must preserve ALL blockers rather than stopping after the first error!
        self.assertIn("ERR-GATE000-DUPLICATE-DEFINITION-001", codes)
        self.assertIn("ERR-GATE000-LATER-STAGE-LEAK-001", codes)
        self.assertIn("ERR-GATE000-SOURCE-MUTATED-DURING-SCAN-001", codes)
        self.assertEqual(val["operationCost"]["diagnosticCardinality"], len(val["findings"]))

    def test_namespace_grammar_covers_variable_width_ns_and_occurrences(self) -> None:
        sample = (
            "### `NS-9` — Cold-start orientation\n"
            "### `NS-9` — Cold resume after agent and host loss\n"
            "| `SLO-DEAD-001` | tombstone | retired |\n"
            "See `NS-1` and `NS-15` and `GOAL-024`.\n"
        )
        alias_map = {
            ("NS-9", "cold-start orientation"): "NS-9",
            ("NS-9", "cold resume after agent and host loss"): "NS-14",
        }
        occs = g0.scan_text_occurrences("sample.md", sample, alias_map=alias_map, tombstoned_ids={"SLO-DEAD-001"})
        by_key = {(o["id"], o["canonicalId"], o["kind"]) for o in occs}
        self.assertIn(("NS-9", "NS-9", "definition"), by_key)
        self.assertIn(("NS-9", "NS-14", "alias"), by_key)
        self.assertIn(("SLO-DEAD-001", "SLO-DEAD-001", "tombstone"), by_key)
        self.assertIn(("NS-1", "NS-1", "reference"), by_key)
        self.assertIn(("NS-15", "NS-15", "reference"), by_key)

    def test_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-g0-cli-") as td:
            bdir = Path(td) / "cli"
            p1 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_declaration_constitution.py"), "run", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=120,
            )
            self.assertTrue(json.loads(p1.stdout)["ok"])
            p2 = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "gate000_declaration_constitution.py"), "verify-bundle", "--bundle-dir", str(bdir)],
                capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(p2.stdout)["state"], "verified")


if __name__ == "__main__":
    unittest.main()
