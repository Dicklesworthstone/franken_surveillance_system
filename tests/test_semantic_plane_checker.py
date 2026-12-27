#!/usr/bin/env python3
"""Planted-negative and positive test suite for three semantic planes enforcement (fss-x4a.1.9 / ADR-0001).

Enforces ADR-0001 three semantic planes doctrine from AGENTS.md:
"Authority, cognition, and effect planes are type-distinct:
 - A value from one plane must not convert into another plane's type without an explicit, audited boundary type.
 - A cognition output (model score, recommendation) can never grant effect authority."

Verification invariants:
1. Positive controls: Real repository passes with 0 errors; compile-fail doctests pass.
2. Compile-fail doctests: Forbidden cross-plane conversions (cognition -> effect authority,
   cognition -> effect intent, effect authority -> cognition belief) fail to compile.
3. Cross-plane import policy: A module declared for one plane (e.g. cognition) cannot import
   authority or effect types outside registered boundary modules.
4. Core type census: Every existing plane type in fss-core (effect.rs, event.rs, belief.rs, region.rs)
   is mapped in architecture/semantic_plane_registry.json.
5. Ambiguous types: Types bridging planes (e.g. AlertEffectRecord, EvidenceGraph) are honestly
   reported as ambiguous findings, never guessed.
6. Fail closed: Corrupt, missing, or empty registry fails closed.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

try:
    from semantic_plane_checker import (
        ERR_COGNITION_GRANTS_EFFECT,
        ERR_DOCTEST_FAILED,
        ERR_REGISTRY_INVALID,
        ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT,
        ERR_UNMAPPED_CORE_TYPE,
        INFO_AMBIGUOUS_TYPE,
        audit_semantic_planes,
        load_semantic_plane_registry,
        verify_compile_fail_doctests,
    )
except ImportError:
    # Will fail when tests run first before implementation
    pass


class TestSemanticPlanesPositiveControls(unittest.TestCase):
    """Positive controls asserting real repo passes all semantic plane checks."""

    def test_real_repo_passes(self) -> None:
        """The real repository passes semantic plane audit with zero errors."""
        is_valid, findings, summary = audit_semantic_planes(ROOT)
        errors = [f.message for f in findings if f.severity == "error"]
        self.assertTrue(is_valid, f"Real repo failed semantic planes audit: {errors}")
        self.assertEqual(summary["status"], "pass")
        self.assertEqual(summary["error_count"], 0)
        self.assertGreaterEqual(summary["types_mapped"], 40)
        self.assertGreater(summary["authority_types"], 0)
        self.assertGreater(summary["cognition_types"], 0)
        self.assertGreater(summary["effect_types"], 0)
        self.assertGreater(summary["ambiguous_types"], 0)

    def test_search_and_probe_ranking_are_separate_from_budget_authority(self) -> None:
        """Search results, suggested probes and risk estimates cannot grant credit or authorize effects."""
        registry, findings = load_semantic_plane_registry(
            ROOT / "architecture/semantic_plane_registry.json", ROOT
        )
        if registry is None:
            self.fail(f"Missing semantic plane registry: {findings}")
        modules = registry["module_declarations"]
        for owner in (
            "crates/fss-core/src/budget_ledger.rs",
            "crates/fss-reference/src/budget_journal.rs",
        ):
            with self.subTest(owner=owner):
                self.assertEqual(modules.get(owner), "authority")
        for derived in (
            "crates/fss-reference/src/dro_scm_guard.rs",
            "crates/fss-reference/src/agent_orient/dro_guard.rs",
            "crates/fss-reference/src/voi_submodular.rs",
            "crates/fss-reference/src/agent_orient/voi_plan.rs",
            "crates/fss-search/src/dbsp_provenance.rs",
            "crates/fss-search/src/dbsp_provenance/durable.rs",
        ):
            with self.subTest(derived=derived):
                self.assertEqual(modules.get(derived), "cognition")

    def test_cli_real_repo_passes(self) -> None:
        """CLI invocation on the real repository exits with code 0."""
        cmd = [sys.executable, str(ROOT / "scripts/semantic_plane_checker.py")]
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(result.returncode, 0, f"CLI failed:\n{result.stderr}\n{result.stdout}")
        self.assertIn("[PASS]", result.stdout)

    def test_cli_json_mode(self) -> None:
        """CLI --json emits valid JSON matching summary and findings structure."""
        cmd = [sys.executable, str(ROOT / "scripts/semantic_plane_checker.py"), "--json"]
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))
        self.assertEqual(result.returncode, 0, f"CLI JSON mode failed:\n{result.stderr}")
        data = json.loads(result.stdout)
        self.assertIn("summary", data)
        self.assertIn("findings", data)
        self.assertEqual(data["summary"]["status"], "pass")
        self.assertEqual(data["summary"]["error_count"], 0)

    def test_doctests_compile_fail_pass(self) -> None:
        """Compile-fail doctests in docs/enforcement/three_semantic_planes_contract.md pass."""
        contract_path = ROOT / "docs/enforcement/three_semantic_planes_contract.md"
        self.assertTrue(contract_path.is_file(), f"Contract doctest file missing: {contract_path}")
        success, test_count, err = verify_compile_fail_doctests(contract_path)
        self.assertTrue(success, f"Compile-fail doctest execution failed: {err}")
        self.assertGreaterEqual(test_count, 4)


class TestPlantedNegativeCrossPlaneImports(unittest.TestCase):
    """Tests failure when unauthorized cross-plane imports occur outside boundary modules."""

    def test_unauthorized_cross_plane_import_fails(self) -> None:
        """A module declared for cognition importing effect types outside boundary fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            bad_module = src_dir / "unauthorized_planner.rs"
            bad_module.write_text(
                """//! Unauthorized planner attempting direct effect imports
use fss_core::effect::EffectAuthority;
use fss_core::effect::EffectIntent;

pub fn trigger_unauthorized_effect(auth: EffectAuthority) {
    // violation
}
""",
                encoding="utf-8",
            )

            # Minimal registry mapping unauthorized_planner.rs to cognition
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            registry_path = reg_dir / "semantic_plane_registry.json"
            registry_path.write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "as_of": "2026-09-01",
                    "registered_boundary_modules": [
                        "crates/fss-core/src/effect.rs"
                    ],
                    "module_declarations": {
                        "crates/fss-cognition/src/unauthorized_planner.rs": "cognition"
                    },
                    "types": {
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"},
                        "EffectIntent": {"file": "crates/fss-core/src/effect.rs", "plane": "effect"}
                    }
                }),
                encoding="utf-8",
            )

            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=registry_path)
            self.assertFalse(is_valid)
            self.assertEqual(summary["status"], "fail")
            codes = [f.code for f in findings]
            self.assertIn(ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT, codes)
            import_finding = next(f for f in findings if f.code == ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT)
            self.assertIn("EffectAuthority", import_finding.message)

    def test_cognition_output_cannot_grant_effect_authority_fails(self) -> None:
        """A cognition output directly converting to EffectAuthority fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            bad_module = src_dir / "model_escalator.rs"
            bad_module.write_text(
                """//! Prohibited cognition-to-effect bridge
use fss_core::belief::BeliefInterval;
use fss_core::effect::EffectAuthority;

pub fn grant_authority_from_model(belief: BeliefInterval) -> EffectAuthority {
    // Prohibited shortcut
    EffectAuthority::new()
}
""",
                encoding="utf-8",
            )

            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            registry_path = reg_dir / "semantic_plane_registry.json"
            registry_path.write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "as_of": "2026-09-01",
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/model_escalator.rs": "cognition"
                    },
                    "types": {
                        "BeliefInterval": {"file": "crates/fss-core/src/belief.rs", "plane": "cognition"},
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"}
                    }
                }),
                encoding="utf-8",
            )

            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=registry_path)
            self.assertFalse(is_valid)
            codes = [f.code for f in findings]
            self.assertTrue(
                ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT in codes or ERR_COGNITION_GRANTS_EFFECT in codes,
                f"Expected cross-plane import or cognition-grants-effect error, got {codes}",
            )


class TestPlantedNegativeCoreTypeCensus(unittest.TestCase):
    """Tests failure when types in fss-core are missing from the registry."""

    def test_unmapped_core_type_fails(self) -> None:
        """A public type in fss-core omitted from registry fails closed with ERR_UNMAPPED_CORE_TYPE."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            # Create a mock fss-core with an unmapped type
            core_dir = tmp_root / "crates" / "fss-core" / "src"
            core_dir.mkdir(parents=True, exist_ok=True)
            (core_dir / "belief.rs").write_text(
                """pub struct BeliefInterval { pub lower: f64, pub upper: f64 }
pub struct UnmappedGhostBelief { pub value: f64 }
""",
                encoding="utf-8",
            )
            (core_dir / "effect.rs").write_text("pub struct EffectIntent;", encoding="utf-8")
            (core_dir / "event.rs").write_text("pub struct EventHypothesis;", encoding="utf-8")
            (core_dir / "region.rs").write_text("pub struct ContextAuthority;", encoding="utf-8")

            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            registry_path = reg_dir / "semantic_plane_registry.json"
            registry_path.write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "as_of": "2026-09-01",
                    "registered_boundary_modules": [],
                    "module_declarations": {},
                    "types": {
                        "BeliefInterval": {"file": "crates/fss-core/src/belief.rs", "plane": "cognition"},
                        "EffectIntent": {"file": "crates/fss-core/src/effect.rs", "plane": "effect"},
                        "EventHypothesis": {"file": "crates/fss-core/src/event.rs", "plane": "cognition"},
                        "ContextAuthority": {"file": "crates/fss-core/src/region.rs", "plane": "authority"}
                    }
                }),
                encoding="utf-8",
            )

            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=registry_path)
            self.assertFalse(is_valid)
            codes = [f.code for f in findings]
            self.assertIn(ERR_UNMAPPED_CORE_TYPE, codes)
            unmapped_finding = next(f for f in findings if f.code == ERR_UNMAPPED_CORE_TYPE)
            self.assertIn("UnmappedGhostBelief", unmapped_finding.message)


class TestAmbiguousTypesReporting(unittest.TestCase):
    """Tests honest reporting of ambiguous/boundary types without guessing."""

    def test_ambiguous_types_reported_honestly(self) -> None:
        """Ambiguous types (e.g. AlertEffectRecord, EvidenceGraph) are reported as findings."""
        is_valid, findings, summary = audit_semantic_planes(ROOT)
        self.assertTrue(is_valid)
        ambiguous_findings = [f for f in findings if f.code == INFO_AMBIGUOUS_TYPE]
        self.assertGreaterEqual(len(ambiguous_findings), 2)
        reported_names = [f.params.get("type_name") for f in ambiguous_findings]
        self.assertIn("AlertEffectRecord", reported_names)
        self.assertIn("EvidenceGraph", reported_names)
        # All ambiguous findings should have non-empty explanation of ambiguity
        for f in ambiguous_findings:
            self.assertTrue(len(f.message) > 10)


class TestPlantedNegativeRegistryIntegrity(unittest.TestCase):
    """Tests failure when registry is missing, corrupt, or empty."""

    def test_missing_registry_fails_closed(self) -> None:
        """Missing registry file fails closed with ERR_REGISTRY_INVALID."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            nonexistent = tmp_root / "architecture" / "nonexistent.json"
            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=nonexistent)
            self.assertFalse(is_valid)
            self.assertIn(ERR_REGISTRY_INVALID, [f.code for f in findings])

    def test_corrupt_registry_fails_closed(self) -> None:
        """Corrupt JSON in registry fails closed with ERR_REGISTRY_INVALID."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            reg_file = reg_dir / "semantic_plane_registry.json"
            reg_file.write_text("{not valid json", encoding="utf-8")
            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=reg_file)
            self.assertFalse(is_valid)
            self.assertIn(ERR_REGISTRY_INVALID, [f.code for f in findings])

    def test_empty_registry_fails_closed(self) -> None:
        """Empty (0 bytes or empty dict) registry fails closed with ERR_REGISTRY_INVALID."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            reg_file = reg_dir / "semantic_plane_registry.json"
            reg_file.write_text("", encoding="utf-8")
            is_valid, findings, summary = audit_semantic_planes(tmp_root, registry_path=reg_file)
            self.assertFalse(is_valid)
            self.assertIn(ERR_REGISTRY_INVALID, [f.code for f in findings])


class TestReviewFindings(unittest.TestCase):
    """Failing tests first corresponding to review-670 findings F1 - F8."""

    def test_finding_1_contract_doc_must_not_use_dummy_structs(self) -> None:
        """Contract doc doctests must not use fictitious dummy structs (F1)."""
        contract_path = ROOT / "docs/enforcement/three_semantic_planes_contract.md"
        content = contract_path.read_text(encoding="utf-8")
        # Prohibit dummy structs in doctests
        for dummy in [
            "pub struct BeliefInterval",
            "pub struct EffectAuthority",
            "pub struct ModelRecommendation",
            "pub struct EffectIntent",
            "pub struct ModelHypothesis",
            "pub struct EffectExecutor",
            "pub struct VlmOutput",
        ]:
            self.assertNotIn(
                dummy,
                content,
                f"Contract doc must not use dummy struct '{dummy}'; must use real workspace types",
            )
        # Must import real workspace types
        self.assertIn("use fss_core::belief::BeliefInterval;", content)
        self.assertIn("use fss_core::effect::EffectAuthority;", content)
        self.assertIn("use fss_core::effect::EffectIntent;", content)
        self.assertIn("use fss_reference::ReferenceAlertPlan;", content)
        self.assertIn("use fss_reference::MockModelOutput;", content)

        # Checker audit must fail closed if dummy structs are present
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            doc_dir = tmp_root / "docs" / "enforcement"
            doc_dir.mkdir(parents=True, exist_ok=True)
            dummy_doc = doc_dir / "three_semantic_planes_contract.md"
            dummy_doc.write_text(
                """# Dummy Contract
```rust,compile_fail
pub struct BeliefInterval { pub lower: u64 }
pub struct EffectAuthority { pub token: String }
fn main() {}
```
""",
                encoding="utf-8",
            )
            from semantic_plane_checker import audit_contract_doc_claims
            findings = audit_contract_doc_claims(tmp_root, dummy_doc)
            codes = [f.code for f in findings]
            self.assertIn(ERR_CONTRACT_DOC_INVALID, codes)

    def test_finding_8_contract_doc_claims_match_code_enforcement(self) -> None:
        """Contract doc claims must match actual code enforcement (F8)."""
        contract_path = ROOT / "docs/enforcement/three_semantic_planes_contract.md"
        content = contract_path.read_text(encoding="utf-8")
        # Invariant 4 must not claim dispatch strictly requires EffectAuthority parameter
        self.assertNotIn(
            "strictly requires an explicit `EffectAuthority` parameter",
            content,
            "Contract doc must not claim dispatch strictly requires EffectAuthority parameter",
        )
        self.assertNotIn(
            "strictly requires an explicit EffectAuthority parameter",
            content,
        )
        self.assertIn(
            "ReferenceAlertPlan",
            content,
            "Contract doc Invariant 4 must reference ReferenceAlertPlan",
        )

        # Checker audit must fail closed if unbacked EffectAuthority dispatch claim is made
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            doc_dir = tmp_root / "docs" / "enforcement"
            doc_dir.mkdir(parents=True, exist_ok=True)
            bad_doc = doc_dir / "three_semantic_planes_contract.md"
            bad_doc.write_text(
                """# Contract
An effect dispatch interface strictly requires an explicit `EffectAuthority` parameter.
```rust,compile_fail
use fss_core::belief::BeliefInterval;
fn main() {}
```
""",
                encoding="utf-8",
            )
            from semantic_plane_checker import audit_contract_doc_claims
            findings = audit_contract_doc_claims(tmp_root, bad_doc)
            codes = [f.code for f in findings]
            self.assertIn(ERR_CONTRACT_DOC_INVALID, codes)

    def test_finding_2_multiline_cross_plane_import_detected(self) -> None:
        """Multiline grouped imports of authority/effect types must be detected (F2)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "multiline_planner.rs").write_text(
                """use fss_core::effect::{
    EffectAuthority,
};
pub fn bad(auth: EffectAuthority) {}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/multiline_planner.rs": "cognition"
                    },
                    "types": {
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Multiline cross-plane import was not caught!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT, codes)

    def test_finding_2_wildcard_cross_plane_import_detected(self) -> None:
        """Wildcard imports of authority/effect modules from cognition must be detected (F2)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "wildcard_planner.rs").write_text(
                """use fss_core::effect::*;
pub fn bad() {}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/wildcard_planner.rs": "cognition",
                        "crates/fss-core/src/effect.rs": "effect",
                    },
                    "types": {
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Wildcard cross-plane import was not caught!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT, codes)

    def test_finding_2_cross_plane_from_into_impl_detected(self) -> None:
        """Cross-plane From/Into implementations outside boundary modules must be detected (F2)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "bad_conversion.rs").write_text(
                """pub struct Belief;
pub struct EffectAuthority;
impl From<Belief> for EffectAuthority {
    fn from(_: Belief) -> Self { EffectAuthority }
}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/bad_conversion.rs": "cognition"
                    },
                    "types": {
                        "Belief": {"file": "crates/fss-cognition/src/bad_conversion.rs", "plane": "cognition"},
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Cross-plane From impl was not caught!")
            codes = [f.code for f in findings]
            self.assertTrue(
                ERR_COGNITION_GRANTS_EFFECT in codes or ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT in codes,
                f"Expected cross-plane error, got {codes}",
            )

    def test_finding_3_cognition_grants_effect_multiline_and_result(self) -> None:
        """Functions returning Result<EffectAuthority, E> and multiline signatures must be caught (F3)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "sneaky_grant.rs").write_text(
                """pub fn grant_result(
    score: f64,
) -> Result<EffectAuthority, String> {
    Ok(EffectAuthority::new())
}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/sneaky_grant.rs": "cognition"
                    },
                    "types": {
                        "EffectAuthority": {"file": "crates/fss-core/src/effect.rs", "plane": "authority"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Multiline Result<EffectAuthority> grant was not caught!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_COGNITION_GRANTS_EFFECT, codes)

    def test_finding_4_all_workspace_modules_must_be_declared(self) -> None:
        """All source modules in audited crates must be declared in module_declarations (F4)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-core" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "unmapped_mod.rs").write_text("pub struct Ghost;", encoding="utf-8")
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {},
                    "types": {"Ghost": {"file": "crates/fss-core/src/unmapped_mod.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Unmapped module in audited crate was not caught!")
            codes = [f.code for f in findings]
            self.assertTrue(
                ERR_REGISTRY_INVALID in codes or ERR_UNMAPPED_CORE_TYPE in codes,
                f"Expected registry invalid or unmapped error, got {codes}",
            )

    def test_finding_5_missing_contract_file_fails_closed(self) -> None:
        """Missing three_semantic_planes_contract.md must fail closed with ERR_DOCTEST_FAILED (F5)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {},
                    "types": {"A": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=True)
            self.assertFalse(is_valid, "Missing contract file must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_DOCTEST_FAILED, codes)

    def test_contract_doc_invalid_mapping_fails(self) -> None:
        """Contract doc with missing invariant mapping must fail verification."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            doc_dir = tmp_root / "docs" / "enforcement"
            doc_dir.mkdir(parents=True, exist_ok=True)
            bad_doc = doc_dir / "three_semantic_planes_contract.md"
            bad_doc.write_text(
                "# Bad Contract\n## Invariant 1: Something\nNo table rows here.\n",
                encoding="utf-8",
            )
            success, count, err = verify_compile_fail_doctests(bad_doc, tmp_root)
            self.assertFalse(success)
            self.assertIn("Invariant 1 has no enforcement row", err)

    def test_finding_5_missing_declared_module_fails_closed(self) -> None:
        """Declared module that does not exist on disk must fail closed (F5)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-core/src/nonexistent_file.rs": "cognition"
                    },
                    "types": {"A": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Nonexistent declared module must fail closed!")
            codes = [f.code for f in findings]
            self.assertTrue(
                ERR_REGISTRY_INVALID in codes or ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT in codes,
                f"Expected error for missing declared module, got {codes}",
            )

    def test_finding_6_composite_multiplane_types_are_ambiguous(self) -> None:
        """EventLineage and EventHypothesis must be declared ambiguous in registry (F6)."""
        registry_path = ROOT / "architecture/semantic_plane_registry.json"
        data = json.loads(registry_path.read_text(encoding="utf-8"))
        types = data.get("types", {})
        self.assertEqual(
            types["EventLineage"]["plane"],
            "ambiguous",
            "EventLineage aggregates cognition and ambiguous types; cannot be pure authority",
        )
        self.assertTrue(len(types["EventLineage"].get("ambiguity_reason", "")) > 10)
        self.assertEqual(
            types["EventHypothesis"]["plane"],
            "ambiguous",
            "EventHypothesis embeds authority evidence and kind; cannot be pure cognition",
        )
        self.assertTrue(len(types["EventHypothesis"].get("ambiguity_reason", "")) > 10)
        self.assertEqual(
            types["EventRevision"]["plane"],
            "ambiguous",
            "EventRevision is type alias for EventHypothesis; cannot be pure cognition",
        )
        self.assertTrue(len(types["EventRevision"].get("ambiguity_reason", "")) > 10)

    def test_finding_7_registry_missing_sections_fails_closed(self) -> None:
        """Registry missing module_declarations or planes must fail closed (F7)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            # Missing module_declarations
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "types": {"A": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Registry missing module_declarations must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_REGISTRY_INVALID, codes)


# Fallbacks for NEG-003 and contract doc diagnostic codes during test execution
ERR_CONTRACT_DOC_INVALID = getattr(
    sys.modules.get("semantic_plane_checker"),
    "ERR_CONTRACT_DOC_INVALID",
    "ERR-SEMPLANE-CONTRACT-DOC-INVALID-001",
)
ERR_MODEL_OUTPUT_REACHES_EFFECT = getattr(
    sys.modules.get("semantic_plane_checker"),
    "ERR_MODEL_OUTPUT_REACHES_EFFECT",
    "ERR-SEMPLANE-MODEL-OUTPUT-REACHES-EFFECT-001",
)
ERR_SINGLE_MODEL_CORROBORATION = getattr(
    sys.modules.get("semantic_plane_checker"),
    "ERR_SINGLE_MODEL_CORROBORATION",
    "ERR-SEMPLANE-SINGLE-MODEL-CORROBORATION-001",
)
ERR_ABSTENTION_AS_NEGATIVE_EVIDENCE = getattr(
    sys.modules.get("semantic_plane_checker"),
    "ERR_ABSTENTION_AS_NEGATIVE_EVIDENCE",
    "ERR-SEMPLANE-ABSTENTION-AS-NEGATIVE-EVIDENCE-001",
)
ERR_MUTABLE_MODEL_GENERATION = getattr(
    sys.modules.get("semantic_plane_checker"),
    "ERR_MUTABLE_MODEL_GENERATION",
    "ERR-SEMPLANE-MUTABLE-MODEL-GENERATION-001",
)


class TestPlantedNegativeDecomposedModelCascade(unittest.TestCase):
    """Planted-negative tests enforcing NEG-003 decomposed model-cascade constraints.

    NEG-003 mandates:
    1. A VLM/model output can never reach an effect type directly.
    2. A single model is never independent corroboration (policy check: min_sources >= 2).
    3. Model abstention/failure is never negative evidence (requires CoverageWitness).
    4. Model generations stay immutable (no 'latest' or mutable alias).
    """

    def test_vlm_or_model_output_directly_reaching_effect_fails_closed(self) -> None:
        """A VLM or model output type directly converting to an effect type fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            bad_module = src_dir / "direct_vlm_effect.rs"
            bad_module.write_text(
                """//! Forbidden direct VLM-to-effect bridge
pub struct VlmOutput {
    pub text: String,
    pub score: f64,
}

pub struct EffectIntent {
    pub action: String,
}

impl From<VlmOutput> for EffectIntent {
    fn from(vlm: VlmOutput) -> Self {
        EffectIntent { action: vlm.text }
    }
}

pub fn trigger_alert_directly(vlm: VlmOutput) -> EffectIntent {
    EffectIntent { action: vlm.text }
}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/direct_vlm_effect.rs": "cognition"
                    },
                    "types": {
                        "VlmOutput": {"file": "crates/fss-cognition/src/direct_vlm_effect.rs", "plane": "cognition"},
                        "EffectIntent": {"file": "crates/fss-cognition/src/direct_vlm_effect.rs", "plane": "effect"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Direct VLM-to-effect bridge must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_MODEL_OUTPUT_REACHES_EFFECT, codes)

    def test_single_model_corroboration_policy_fails_closed(self) -> None:
        """A policy or configuration permitting single-model corroboration (< 2 sources) fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            arch_dir = tmp_root / "architecture"
            arch_dir.mkdir(parents=True, exist_ok=True)
            # Corroboration policy declaring single-model corroboration
            (arch_dir / "corroboration_policy.json").write_text(
                json.dumps({
                    "schema": "fss.corroboration_policy.v1",
                    "corroboration": {
                        "min_sources": 1,
                        "allow_single_model": True
                    }
                }),
                encoding="utf-8",
            )
            (arch_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {},
                    "types": {"Dummy": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Single-model corroboration policy (min_sources < 2) must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_SINGLE_MODEL_CORROBORATION, codes)

    def test_model_abstention_as_negative_evidence_fails_closed(self) -> None:
        """Coercing model abstention or failure into negative evidence / CoverageWitness fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates" / "fss-cognition" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            bad_module = src_dir / "abstention_leak.rs"
            bad_module.write_text(
                """//! Prohibited: treating model abstention as absence
pub struct MockModelOutcome;
pub struct CoverageWitness;

pub fn abstention_to_coverage_witness(_outcome: MockModelOutcome) -> CoverageWitness {
    CoverageWitness
}

impl From<MockModelOutcome> for CoverageWitness {
    fn from(_: MockModelOutcome) -> Self {
        CoverageWitness
    }
}
""",
                encoding="utf-8",
            )
            reg_dir = tmp_root / "architecture"
            reg_dir.mkdir(parents=True, exist_ok=True)
            (reg_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/abstention_leak.rs": "cognition"
                    },
                    "types": {
                        "MockModelOutcome": {"file": "crates/fss-cognition/src/abstention_leak.rs", "plane": "cognition"},
                        "CoverageWitness": {"file": "crates/fss-cognition/src/abstention_leak.rs", "plane": "authority"}
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Treating model abstention as negative evidence must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_ABSTENTION_AS_NEGATIVE_EVIDENCE, codes)

    def test_mutable_model_generation_fails_closed(self) -> None:
        """Declaring or referencing a mutable model generation alias (e.g. 'latest') fails closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            arch_dir = tmp_root / "architecture"
            arch_dir.mkdir(parents=True, exist_ok=True)
            # Model runtime registry with forbidden mutable generation
            (arch_dir / "model_runtime_registry.json").write_text(
                json.dumps({
                    "schema": "fss.model_runtime_registry.v1",
                    "asOf": "2026-08-31",
                    "models": [
                        {
                            "name": "yolo-frontier",
                            "generation": "yolo26:latest",
                            "status": "active"
                        }
                    ]
                }),
                encoding="utf-8",
            )
            (arch_dir / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {},
                    "types": {"Dummy": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}},
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Mutable model generation ('latest') must fail closed!")
            codes = [f.code for f in findings]
            self.assertIn(ERR_MUTABLE_MODEL_GENERATION, codes)

    def test_try_from_and_unlisted_effect_types_must_fail_closed(self) -> None:
        """TryFrom, TryInto, generic functions, and canonical effect types (e.g. Obligation) must fail closed under NEG-003."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct ModelOutput;
pub struct EffectIntent;
pub struct Obligation;

impl TryFrom<ModelOutput> for EffectIntent {
    type Error = ();
    fn try_from(_: ModelOutput) -> Result<Self, Self::Error> { Ok(EffectIntent) }
}
pub fn generic_bridge<T>(m: ModelOutput) -> EffectIntent { EffectIntent }
pub fn model_to_obligation(m: ModelOutput) -> Obligation { Obligation }
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "ModelOutput": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "cognition"},
                    "EffectIntent": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "effect"},
                    "Obligation": {"file": "crates/fss-core/src/effect.rs", "plane": "effect"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "TryFrom, generic functions, and Obligation return must fail closed under NEG-003")
            codes = [f.code for f in findings]
            self.assertIn(ERR_MODEL_OUTPUT_REACHES_EFFECT, codes)

    def test_method_bridge_and_tuple_args_fail_closed(self) -> None:
        """Method on ModelOutput (impl ModelOutput { fn to_effect(&self) -> EffectIntent }) and tuple args (fn tuple_bridge(input: (ModelOutput, bool)) -> EffectIntent) must fail closed with ERR_MODEL_OUTPUT_REACHES_EFFECT."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct ModelOutput;
pub struct EffectIntent;

impl ModelOutput {
    pub fn to_effect(&self) -> EffectIntent {
        EffectIntent
    }
}

pub fn tuple_bridge(input: (ModelOutput, bool)) -> EffectIntent {
    EffectIntent
}

pub struct ProposalReview;
pub struct RgbInference;
pub struct SqueezeNetPrediction;
pub fn proposal_bridge(review: ProposalReview) -> EffectIntent { EffectIntent }
pub fn detector_bridge(output: &RgbInference) -> EffectIntent { EffectIntent }
pub fn classifier_bridge(result: Option<SqueezeNetPrediction>) -> EffectIntent { EffectIntent }
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "ModelOutput": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "cognition"},
                    "EffectIntent": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "effect"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Method bridge and tuple arg bridge must fail closed under NEG-003")
            model_effect_findings = [f for f in findings if f.code == ERR_MODEL_OUTPUT_REACHES_EFFECT]
            self.assertGreaterEqual(len(model_effect_findings), 2, f"Expected at least 2 findings for ERR_MODEL_OUTPUT_REACHES_EFFECT, got {model_effect_findings}")
            functions_flagged = {f.params.get("function") for f in model_effect_findings}
            self.assertIn("to_effect", functions_flagged)
            self.assertIn("tuple_bridge", functions_flagged)
            self.assertIn("proposal_bridge", functions_flagged)
            self.assertIn("detector_bridge", functions_flagged)
            self.assertIn("classifier_bridge", functions_flagged)

    def test_generic_return_with_effect_bounds_fail_closed(self) -> None:
        """Generic return with effect bound (fn bridge<T: Into<EffectIntent>>(m: ModelOutput) -> T) and where-clause forms must fail closed with ERR_MODEL_OUTPUT_REACHES_EFFECT."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct ModelOutput;
pub struct EffectIntent;

pub fn bridge_inline<T: Into<EffectIntent>>(m: ModelOutput) -> T {
    unimplemented!()
}

pub fn bridge_where<T>(m: ModelOutput) -> T where T: From<ModelOutput> + Into<EffectIntent> {
    unimplemented!()
}

pub fn bridge_reverse_where<T>(m: ModelOutput) -> T where EffectIntent: From<T> {
    unimplemented!()
}

pub fn bridge_generic_result<T: Into<EffectIntent>>(m: ModelOutput) -> Result<T, String> {
    unimplemented!()
}
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "ModelOutput": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "cognition"},
                    "EffectIntent": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "effect"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Generic returns with effect bounds must fail closed under NEG-003")
            model_effect_findings = [f for f in findings if f.code == ERR_MODEL_OUTPUT_REACHES_EFFECT]
            functions_flagged = {f.params.get("function") for f in model_effect_findings}
            self.assertIn("bridge_inline", functions_flagged, f"bridge_inline missing from {model_effect_findings}")
            self.assertIn("bridge_where", functions_flagged, f"bridge_where missing from {model_effect_findings}")
            self.assertIn("bridge_reverse_where", functions_flagged, f"bridge_reverse_where missing from {model_effect_findings}")
            self.assertIn("bridge_generic_result", functions_flagged, f"bridge_generic_result missing from {model_effect_findings}")

    def test_path_qualified_and_use_renamed_where_clauses_fail_closed(self) -> None:
        """Path-qualified where clauses (crate::, ::fss_core::, super::, self::) and use-renames must fail closed under NEG-003."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct ModelOutput;
pub struct EffectIntent;

// 1. crate:: path in reverse where-clause
pub fn bridge_crate_reverse<T>(m: ModelOutput) -> T where crate::effect::EffectIntent: From<T> {
    unimplemented!()
}

// 2. ::fss_core:: path in reverse where-clause
pub fn bridge_core_reverse<T>(m: ModelOutput) -> T where ::fss_core::effect::EffectIntent: From<T> {
    unimplemented!()
}

// 3. super:: path in reverse where-clause
pub fn bridge_super_reverse<T>(m: ModelOutput) -> T where super::effect::EffectIntent: From<T> {
    unimplemented!()
}

// 4. self:: path in reverse where-clause
pub fn bridge_self_reverse<T>(m: ModelOutput) -> T where self::effect::EffectIntent: From<T> {
    unimplemented!()
}

// 5. use-rename in reverse where-clause
use crate::effect::EffectIntent as CustomIntent;
pub fn bridge_use_rename_reverse<T>(m: ModelOutput) -> T where CustomIntent: From<T> {
    unimplemented!()
}

// 6. use-rename in forward where-clause
pub fn bridge_use_rename_forward<T>(m: ModelOutput) -> T where T: Into<CustomIntent> {
    unimplemented!()
}

// 7. use-rename in inline generic bound
pub fn bridge_use_rename_inline<T: Into<CustomIntent>>(m: ModelOutput) -> T {
    unimplemented!()
}

// 8. TryFrom with path qualification
pub fn bridge_try_from_crate<T>(m: ModelOutput) -> T where crate::effect::EffectIntent: TryFrom<T> {
    unimplemented!()
}
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "ModelOutput": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "cognition"},
                    "EffectIntent": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "effect"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Path-qualified and use-renamed where clauses must fail closed under NEG-003")
            model_effect_findings = [f for f in findings if f.code == ERR_MODEL_OUTPUT_REACHES_EFFECT]
            functions_flagged = {f.params.get("function") for f in model_effect_findings}
            self.assertIn("bridge_crate_reverse", functions_flagged)
            self.assertIn("bridge_core_reverse", functions_flagged)
            self.assertIn("bridge_super_reverse", functions_flagged)
            self.assertIn("bridge_self_reverse", functions_flagged)
            self.assertIn("bridge_use_rename_reverse", functions_flagged)
            self.assertIn("bridge_use_rename_forward", functions_flagged)
            self.assertIn("bridge_use_rename_inline", functions_flagged)
            self.assertIn("bridge_try_from_crate", functions_flagged)

    def test_path_qualified_and_use_renamed_authority_types_fail_closed(self) -> None:
        """Path-qualified and use-renamed authority types (EffectAuthority) in cognition return types and reverse bounds fail closed (fss-en549)."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct EffectAuthority;

use crate::authority::EffectAuthority as CustomAuth;

// 1. crate:: path to EffectAuthority in reverse where-clause
pub fn grant_crate_auth<T>() -> T where crate::authority::EffectAuthority: From<T> {
    unimplemented!()
}

// 2. use-rename to EffectAuthority in reverse where-clause
pub fn grant_use_rename_auth<T>() -> T where CustomAuth: From<T> {
    unimplemented!()
}

// 3. direct use-rename return type
pub fn grant_direct_auth() -> CustomAuth {
    unimplemented!()
}
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "EffectAuthority": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "authority"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Path-qualified and use-renamed authority types must fail closed under ADR-0001")
            auth_findings = [f for f in findings if f.code == ERR_COGNITION_GRANTS_EFFECT]
            functions_flagged = {f.params.get("function") for f in auth_findings}
            self.assertIn("grant_crate_auth", functions_flagged)
            self.assertIn("grant_use_rename_auth", functions_flagged)
            self.assertIn("grant_direct_auth", functions_flagged)

    def test_type_aliases_to_model_and_effect_types_fail_closed(self) -> None:
        """Type aliases to ModelOutput and EffectIntent (including pub type, chained, and tuple) must fail closed with ERR_MODEL_OUTPUT_REACHES_EFFECT."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "bridge.rs").write_text("""
pub struct ModelOutput;
pub struct EffectIntent;

type AliasOutput = ModelOutput;
pub type CustomEffect = EffectIntent;
type ChainedOutput = AliasOutput;
pub(crate) type AliasTuple = (AliasOutput, bool);

pub fn alias_bridge(m: AliasOutput) -> EffectIntent {
    EffectIntent
}

pub fn effect_alias_bridge(m: ModelOutput) -> CustomEffect {
    CustomEffect
}

pub fn chain_bridge(m: ChainedOutput) -> CustomEffect {
    CustomEffect
}

pub fn tuple_alias_bridge(m: AliasTuple) -> EffectIntent {
    EffectIntent
}

impl AliasOutput {
    pub fn to_effect(&self) -> EffectIntent {
        EffectIntent
    }
}
""", encoding="utf-8")
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {"crates/fss-cognition/src/bridge.rs": "cognition"},
                "types": {
                    "ModelOutput": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "cognition"},
                    "EffectIntent": {"file": "crates/fss-cognition/src/bridge.rs", "plane": "effect"}
                }
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Type aliases must fail closed under NEG-003")
            model_effect_findings = [f for f in findings if f.code == ERR_MODEL_OUTPUT_REACHES_EFFECT]
            functions_flagged = {f.params.get("function") for f in model_effect_findings}
            self.assertIn("alias_bridge", functions_flagged, f"alias_bridge missing from {model_effect_findings}")
            self.assertIn("effect_alias_bridge", functions_flagged, f"effect_alias_bridge missing from {model_effect_findings}")
            self.assertIn("chain_bridge", functions_flagged, f"chain_bridge missing from {model_effect_findings}")
            self.assertIn("tuple_alias_bridge", functions_flagged, f"tuple_alias_bridge missing from {model_effect_findings}")
            self.assertIn("to_effect", functions_flagged, f"to_effect method on AliasOutput missing from {model_effect_findings}")


    def test_corrupt_corroboration_policy_json_must_fail_closed(self) -> None:
        """Corrupt JSON in corroboration policy files must fail closed with an error finding."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            arch = tmp_root / "architecture"
            arch.mkdir(parents=True, exist_ok=True)
            (arch / "corroboration_policy.json").write_text("{ unclosed json: ", encoding="utf-8")
            (arch / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {},
                "types": {"Dummy": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}}
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Corrupt JSON in corroboration policy must fail closed, not silently continue")
            codes = [f.code for f in findings]
            self.assertIn(ERR_SINGLE_MODEL_CORROBORATION, codes)

    def test_corrupt_model_generation_json_must_fail_closed(self) -> None:
        """Corrupt JSON in model manifest files must fail closed with an error finding."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            arch = tmp_root / "architecture"
            arch.mkdir(parents=True, exist_ok=True)
            (arch / "model_manifest.json").write_text("{ malformed: ", encoding="utf-8")
            (arch / "semantic_plane_registry.json").write_text(json.dumps({
                "schema": "fss.semantic_plane_registry.v1",
                "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                "registered_boundary_modules": [],
                "module_declarations": {},
                "types": {"Dummy": {"file": "crates/fss-core/src/effect.rs", "plane": "support"}}
            }), encoding="utf-8")
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Corrupt JSON in model manifest must fail closed, not silently continue")
            codes = [f.code for f in findings]
            self.assertIn(ERR_MUTABLE_MODEL_GENERATION, codes)

    def test_missing_core_file_must_fail_census(self) -> None:
        """Missing mandatory core file in type census must emit an error finding."""
        from semantic_plane_checker import audit_fss_core_type_census, ERR_UNMAPPED_CORE_TYPE
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            findings = audit_fss_core_type_census(tmp_root, {"types": {}})
            self.assertTrue(
                any(f.code == ERR_UNMAPPED_CORE_TYPE and f.severity == "error" for f in findings),
                "Missing mandatory core file must emit an error finding",
            )

    def test_ungated_unvalidated_constructor_fails_closed(self) -> None:
        """Ungated from_unvalidated_for_test in subsystem_generation macro must fail closed (review-749 #6)."""
        from semantic_plane_checker import audit_subsystem_generation_constructors, ERR_MUTABLE_MODEL_GENERATION
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            core_ids = tmp_root / "crates" / "fss-core" / "src" / "ids.rs"
            core_ids.parent.mkdir(parents=True, exist_ok=True)
            core_ids.write_text(
                """macro_rules! subsystem_generation {
    ($name:ident) => {
        pub struct $name(String);
        impl $name {
            #[doc(hidden)]
            pub fn from_unvalidated_for_test(value: impl Into<String>) -> Self {
                Self(value.into())
            }
        }
    };
}
""",
                encoding="utf-8",
            )
            findings = audit_subsystem_generation_constructors(tmp_root)
            self.assertTrue(
                any(f.code == ERR_MUTABLE_MODEL_GENERATION for f in findings),
                "Ungated from_unvalidated_for_test constructor must emit ERR_MUTABLE_MODEL_GENERATION",
            )

    def test_production_call_to_unvalidated_constructor_fails_closed(self) -> None:
        """Call to from_unvalidated_for_test in any crate src/ must fail closed."""
        from semantic_plane_checker import audit_subsystem_generation_constructors, ERR_MUTABLE_MODEL_GENERATION
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            prod_src = tmp_root / "crates" / "fss-reference" / "src" / "lib.rs"
            prod_src.parent.mkdir(parents=True, exist_ok=True)
            prod_src.write_text(
                """pub fn leak() {
    let _ = fss_core::ids::ModelGeneration::from_unvalidated_for_test("model:detector:latest");
}
""",
                encoding="utf-8",
            )
            findings = audit_subsystem_generation_constructors(tmp_root)
            self.assertTrue(
                any(f.code == ERR_MUTABLE_MODEL_GENERATION for f in findings),
                "Production call to from_unvalidated_for_test must emit ERR_MUTABLE_MODEL_GENERATION",
            )

    def test_current_repo_unvalidated_constructor_strictly_feature_gated(self) -> None:
        """Real repo must feature-gate from_unvalidated_for_test and have zero production callers."""
        from semantic_plane_checker import audit_subsystem_generation_constructors
        findings = audit_subsystem_generation_constructors(ROOT)
        errors = [f for f in findings if f.severity == "error"]
        self.assertEqual(errors, [], f"Subsystem generation constructor audit failed on repo: {errors}")

    def test_associated_error_types_do_not_poison_unrelated_modules(self) -> None:
        """Trait impl associated types (type Error = ModelManifestError) must not leak across workspace_alias_map."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            core_src = tmp_root / "crates/fss-core/src"
            core_src.mkdir(parents=True, exist_ok=True)
            for core_name in ("effect.rs", "event.rs", "belief.rs", "region.rs"):
                (core_src / core_name).write_text("", encoding="utf-8")
            obj_src = tmp_root / "crates/fss-object/src"
            obj_src.mkdir(parents=True, exist_ok=True)
            (obj_src / "manifest.rs").write_text(
                """pub struct ModelManifestError;
pub struct Manifest;
impl TryFrom<&[u8]> for Manifest {
    type Error = ModelManifestError;
    fn try_from(_: &[u8]) -> Result<Self, Self::Error> { Ok(Manifest) }
}
type LocalSecretAlias = ModelManifestError;
""",
                encoding="utf-8",
            )
            ref_src = tmp_root / "crates/fss-reference/src"
            ref_src.mkdir(parents=True, exist_ok=True)
            (ref_src / "checkpoint.rs").write_text(
                """pub struct EffectState;
pub struct Error;
pub fn match_recovered_journal() -> Result<EffectState, Error> {
    Ok(EffectState)
}
""",
                encoding="utf-8",
            )
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-core/src/effect.rs": "effect",
                        "crates/fss-core/src/event.rs": "ambiguous",
                        "crates/fss-core/src/belief.rs": "cognition",
                        "crates/fss-core/src/region.rs": "authority",
                        "crates/fss-object/src/manifest.rs": "support",
                        "crates/fss-reference/src/checkpoint.rs": "support",
                    },
                    "types": {
                        "EffectState": {"file": "crates/fss-reference/src/checkpoint.rs", "plane": "effect"},
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            model_effect_findings = [f for f in findings if f.code == ERR_MODEL_OUTPUT_REACHES_EFFECT]
            self.assertEqual(
                model_effect_findings,
                [],
                f"Associated/private Error type falsely poisoned unrelated module: {model_effect_findings}",
            )
            self.assertTrue(is_valid, f"Unexpected findings: {findings}")

    def test_private_associated_type_in_other_module_does_not_pollute_workspace_aliases(self) -> None:
        """Trait associated types like `type Error = ModelManifestError;` in one module must not pollute unrelated modules."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            core_src = tmp_root / "crates/fss-core/src"
            core_src.mkdir(parents=True, exist_ok=True)
            for fname in ("effect.rs", "event.rs", "belief.rs", "region.rs"):
                (core_src / fname).write_text("", encoding="utf-8")
            src = tmp_root / "crates/fss-object/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "model_manifest.rs").write_text(
                """pub struct ModelManifestError;
impl TryFrom<&str> for () {
    type Error = ModelManifestError;
    fn try_from(_: &str) -> Result<Self, Self::Error> { Ok(()) }
}
""",
                encoding="utf-8",
            )
            (src / "clean_helper.rs").write_text(
                """pub struct EffectIntent;
type HelperResult<T> = Result<T, Box<dyn std::error::Error>>;
pub fn load_intent() -> HelperResult<EffectIntent> {
    Ok(EffectIntent)
}
""",
                encoding="utf-8",
            )
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-core/src/effect.rs": "support",
                        "crates/fss-core/src/event.rs": "support",
                        "crates/fss-core/src/belief.rs": "support",
                        "crates/fss-core/src/region.rs": "support",
                        "crates/fss-object/src/model_manifest.rs": "support",
                        "crates/fss-object/src/clean_helper.rs": "support",
                    },
                    "types": {
                        "EffectIntent": {"file": "crates/fss-object/src/clean_helper.rs", "plane": "effect"},
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertTrue(
                is_valid,
                f"Private associated type polluted unrelated module: {[f.message for f in findings if f.severity == 'error']}",
            )

    def test_pub_cross_module_model_type_alias_still_fails_closed(self) -> None:
        """Public cross-module type alias to ModelOutput must still be caught under NEG-003."""
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src = tmp_root / "crates/fss-cognition/src"
            src.mkdir(parents=True, exist_ok=True)
            (src / "defs.rs").write_text(
                """pub struct ModelOutput;
pub type ExportedModelScore = ModelOutput;
""",
                encoding="utf-8",
            )
            (src / "consumer.rs").write_text(
                """pub struct EffectIntent;
pub fn sneaky_bridge(score: ExportedModelScore) -> EffectIntent {
    let _ = score;
    EffectIntent
}
""",
                encoding="utf-8",
            )
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/defs.rs": "cognition",
                        "crates/fss-cognition/src/consumer.rs": "cognition",
                    },
                    "types": {
                        "ModelOutput": {"file": "crates/fss-cognition/src/defs.rs", "plane": "cognition"},
                        "EffectIntent": {"file": "crates/fss-cognition/src/consumer.rs", "plane": "effect"},
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid, "Cross-module pub type alias to ModelOutput must fail closed")
            self.assertIn(ERR_MODEL_OUTPUT_REACHES_EFFECT, [f.code for f in findings])

    def test_inline_attribute_and_const_generic_impl_alias_edge_cases(self) -> None:
        """Inline attributes on pub type aliases still fail closed; const-generic/attributed impl associated types are skipped."""
        from semantic_plane_checker import extract_type_aliases

        src_assoc = """
#[cfg(test)] impl Foo { type Error = ModelManifestError; }
impl<const N: usize> Bar<{ N + 1 }> {
    type Error = ModelManifestError;
}
#[doc(hidden)] pub type SneakyModel = ModelOutput;
#[allow(dead_code)] #[cfg(feature = "x")] pub(crate) type CrateModel = VlmOutput;
"""
        pub_aliases = extract_type_aliases(src_assoc, pub_only=True)
        self.assertNotIn("Error", pub_aliases)
        self.assertEqual(pub_aliases.get("SneakyModel"), "ModelOutput")
        self.assertEqual(pub_aliases.get("CrateModel"), "VlmOutput")

        all_aliases = extract_type_aliases(src_assoc, pub_only=False)
        self.assertNotIn("Error", all_aliases)
        self.assertEqual(all_aliases.get("SneakyModel"), "ModelOutput")
        self.assertEqual(all_aliases.get("CrateModel"), "VlmOutput")

    def test_multiline_singleline_comment_and_qualified_bypass_hardening(self) -> None:
        """Close comment, multi-line pub, single-line block, RPIT, arrow-generic, and qualified From/use bypasses."""
        from semantic_plane_checker import extract_type_aliases

        src = """
#![allow(dead_code)]
pub
type MultiLinePub = ModelOutput;
pub mod inner { #![allow(unused)] pub type InlineModAlias = VlmOutput; impl Foo { type Error = ModelManifestError; } }
const X: usize = 1; pub type AfterSemi = ModelOutput;
pub type CommentMasked = /* where */ ModelOutput;
pub type CommentInnocent = /* ModelOutput */ u32;
pub type ArrowGeneric <F = fn() -> u8> = ModelOutput;
pub type PreWhere<T> where T: Copy = ModelOutput;
pub type r#RawAlias = VlmOutput;
# [ doc(hidden) ] pub type SpacedOuterAttr = ModelOutput;
pub mod spaced_inner { # ! [ allow(dead_code) ] pub type SpacedInnerAttr = VlmOutput; }
fn rpit_return() ->
impl Copy {
    type LocalInsideRpit = ModelOutput;
    0u8
}
"""
        pub_aliases = extract_type_aliases(src, pub_only=True)
        self.assertNotIn("Error", pub_aliases)
        self.assertNotIn("LocalInsideRpit", pub_aliases)
        self.assertEqual(pub_aliases.get("MultiLinePub"), "ModelOutput")
        self.assertEqual(pub_aliases.get("InlineModAlias"), "VlmOutput")
        self.assertEqual(pub_aliases.get("AfterSemi"), "ModelOutput")
        self.assertEqual(pub_aliases.get("CommentMasked"), "ModelOutput")
        self.assertEqual(pub_aliases.get("CommentInnocent"), "u32")
        self.assertEqual(pub_aliases.get("ArrowGeneric"), "ModelOutput")
        self.assertEqual(pub_aliases.get("PreWhere"), "ModelOutput")
        self.assertEqual(pub_aliases.get("RawAlias"), "VlmOutput")
        self.assertEqual(pub_aliases.get("SpacedOuterAttr"), "ModelOutput")
        self.assertEqual(pub_aliases.get("SpacedInnerAttr"), "VlmOutput")

        all_aliases = extract_type_aliases(src, pub_only=False)
        self.assertNotIn("Error", all_aliases)
        self.assertEqual(all_aliases.get("LocalInsideRpit"), "ModelOutput")

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            src_dir = tmp_root / "crates/fss-cognition/src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "bypass.rs").write_text(
                """use fss_core::effect::/* ; */ EffectIntent;
impl /* sneaky */ core::convert::From<ModelOutput> for EffectIntent {}
""",
                encoding="utf-8",
            )
            (src_dir / "clean_comments.rs").write_text(
                """// Never write: use fss_core::effect::EffectIntent;
// Never write: impl From<ModelOutput> for EffectIntent {}
pub fn benign() {}
""",
                encoding="utf-8",
            )
            reg = tmp_root / "architecture"
            reg.mkdir(parents=True, exist_ok=True)
            (reg / "semantic_plane_registry.json").write_text(
                json.dumps({
                    "schema": "fss.semantic_plane_registry.v1",
                    "planes": {"authority": {}, "cognition": {}, "effect": {}, "ambiguous": {}, "support": {}},
                    "registered_boundary_modules": [],
                    "module_declarations": {
                        "crates/fss-cognition/src/bypass.rs": "cognition",
                        "crates/fss-cognition/src/clean_comments.rs": "cognition",
                    },
                    "types": {
                        "ModelOutput": {"file": "crates/fss-cognition/src/bypass.rs", "plane": "cognition"},
                        "EffectIntent": {"file": "crates/fss-cognition/src/bypass.rs", "plane": "effect"},
                    },
                }),
                encoding="utf-8",
            )
            is_valid, findings, _ = audit_semantic_planes(tmp_root, check_doctests=False)
            self.assertFalse(is_valid)
            bypass_codes = [f.code for f in findings if f.file.endswith("bypass.rs")]
            clean_findings = [f for f in findings if f.file.endswith("clean_comments.rs")]
            self.assertIn(ERR_UNAUTHORIZED_CROSS_PLANE_IMPORT, bypass_codes)
            self.assertIn(ERR_MODEL_OUTPUT_REACHES_EFFECT, bypass_codes)
            self.assertEqual(clean_findings, [])


if __name__ == "__main__":
    unittest.main()


