#!/usr/bin/env python3
"""Planted-negative test suite for architecture/registry consistency checker (fss-x4a.6.9 / FSS-009).

Enforces that:
1. Missing identifiers (in either direction) fail deterministically with ERR-CONSISTENCY-MISSING-IDENTIFIER-001.
2. Contradicted metadata between architecture JSON and registry Markdown fails with ERR-CONSISTENCY-CONTRADICTED-METADATA-001.
3. Count/cardinality mismatches fail with ERR-CONSISTENCY-COUNT-MISMATCH-001.
4. Dangling references to nonexistent gates, views, capabilities fail with ERR-CONSISTENCY-DANGLING-REFERENCE-001.
5. Active components referencing tombstoned IDs fail with ERR-CONSISTENCY-TOMBSTONE-IN-USE-001.
6. Unregistered schemas/domains implemented or present on disk fail with ERR-CONSISTENCY-UNREGISTERED-RUST-001.
7. Missing mandatory files fail closed with ERR-CONSISTENCY-MISSING-FILE-001.
8. Malformed/corrupt files fail closed with ERR-CONSISTENCY-CORRUPT-FILE-001.
9. Live repository passes with 0 errors and complete consistency across all 116 invariants, 27 algorithms,
   13 publication primitives, 47 imports, 14 operations, 8 views, 15 lanes, 41 costs, and 72 schemas.
10. CLI exits with code 0 and emits compliant text, JSON, and report formats.
11. Adversarial review remediation tests (review-529):
    - CRITICAL fail-closed on unreadable or empty stable-ID index (stops immediately, zero dangling errors)
    - Tombstone validation for Section 3.10 operationRefs, viewRefs, knowledgeStateRefs, provenanceClassRefs
    - Vacuous consistency prevention (rejects empty collections and missing root collection keys)
    - Duplicate identifier detection in Markdown tables and JSON array mappings
    - Comprehensive cross-checks for model runtime, dependencies, crate topology, and sub-registries
    - Spaced delimiter row parsing in markdown tables
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import stable_id_audit

from architecture_registry_consistency import (
    ERR_CORRUPT_FILE,
    ERR_COUNT_MISMATCH,
    ERR_CONTRADICTED_METADATA,
    ERR_DANGLING_REFERENCE,
    ERR_GRAPH_MISSING_COMPLEXITY_WITNESS,
    ERR_GRAPH_MISSING_OUTPUT_WITNESS,
    ERR_GRAPH_MISSING_TIE_BREAK,
    ERR_GRAPH_PROJECTION_MISMATCH,
    ERR_GRAPH_STABLE_ID_DRIFT,
    ERR_GRAPH_UNREGISTERED_PROJECTION,
    ERR_MISSING_FILE,
    ERR_MISSING_IDENTIFIER,
    ERR_TOMBSTONE_IN_USE,
    ERR_UNREGISTERED_RUST_IDENTIFIER,
    anchor_projection_errors,
    parse_markdown_table_rows,
    validate_consistency,
)


def create_mock_repo(tmp_path: Path) -> Path:
    """Creates a fast, isolated repository replica using symlinks for mutation tests."""
    for dir_name in ("architecture", "registries", "schemas", "crates", "scripts"):
        src_dir = ROOT / dir_name
        dst_dir = tmp_path / dir_name
        dst_dir.mkdir(parents=True, exist_ok=True)
        if dir_name == "crates":
            for sub in src_dir.iterdir():
                (dst_dir / sub.name).symlink_to(sub)
        else:
            for item in src_dir.iterdir():
                if item.is_file():
                    (dst_dir / item.name).symlink_to(item)
                elif item.is_dir():
                    (dst_dir / item.name).symlink_to(item)

    plan_file = ROOT / "COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md"
    if plan_file.is_file():
        (tmp_path / plan_file.name).symlink_to(plan_file)
    (tmp_path / "README.md").symlink_to(ROOT / "README.md")
    (tmp_path / "docs").symlink_to(ROOT / "docs")

    return tmp_path


class TestLiveRepoConsistency(unittest.TestCase):
    """Verifies that the actual repository passes all architecture/registry consistency checks."""

    def test_static_offline_reader_includes_every_registered_json_resource(self) -> None:
        # Catch registry additions before building an installed package. Preserve
        # duplicates on each side and require the embedded order explicitly.
        registry = (ROOT / "registries/SCHEMAS.md").read_text()
        reader = (ROOT / "crates/fss-cli/src/fss_cmd/schema_bundle.rs").read_text()
        expected = re.findall(r"`schemas/([a-zA-Z0-9_.-]+\.json)`", registry)
        self.assertTrue(expected)
        self.assertEqual(len(expected), len(set(expected)))
        block = reader.split("= resources![", 1)[1].split("];", 1)[0]
        embedded = re.findall(r'"([a-zA-Z0-9_.-]+\.json)"', block)
        self.assertCountEqual(expected, embedded)
        self.assertEqual(sorted(expected), embedded)

    def test_live_repo_passes(self) -> None:
        is_valid, findings, summary = validate_consistency(ROOT)
        self.assertTrue(
            is_valid,
            f"Live repo failed consistency check with {len(findings)} findings: {[f.message for f in findings]}",
        )
        self.assertEqual(len(findings), 0)
        self.assertEqual(summary["status"], "pass")
        self.assertEqual(summary["error_count"], 0)
        self.assertEqual(summary["invariants_count"], 116)
        self.assertEqual(summary["algorithms_count"], 36)
        self.assertEqual(summary["publication_primitives_count"], 13)
        self.assertEqual(summary["franken_imports_count"], 48)
        imports = json.loads((ROOT / "architecture/franken_imports.json").read_bytes())["imports"]
        self.assertIn(
            ("IMP-FTUI-COCKPIT-001", "fss-cli", "GATE-115"),
            [(row["id"], row["owner"], row["gate"]) for row in imports],
        )
        self.assertEqual(summary["agent_operations_count"], 14)
        self.assertEqual(summary["agent_views_count"], 8)
        self.assertEqual(summary["qualification_lanes_count"], 16)
        self.assertEqual(summary["costs_count"], 41)
        # RC-158 names eleven existing CLI/MCP payloads. Native H2 v2 already
        # had its own row and must not be counted again.
        # RC-95, RC-104 and RC-97 add review, declaration and authoring receipts.
        # RC-182/183 split supervision and policy refusals and unified validation.
        # RC-184 registers the standalone fss-daemon error already on the wire.
        # RC-203 adds one input selector and one output document for three media profiles.
        self.assertEqual(summary["schemas_count"], 274)
        rows = parse_markdown_table_rows((ROOT / "registries/SCHEMAS.md").read_text())
        for registry_id, name in [
            ("SCHEMA-AGENT-MEDIA-HYDRATION-REQUEST-001", "agent_media_hydration_request.v1"),
            ("SCHEMA-AGENT-MEDIA-HYDRATION-PAYLOAD-001", "agent_media_hydration_payload.v1"),
            ("SCHEMA-DAEMON-ERROR-001", "daemon_error.v1"),
            ("SCHEMA-SITE-DAEMON-DIAGNOSTIC-001", "site_daemon_diagnostic.v1"),
            ("SCHEMA-SITE-POLICY-DIAGNOSTIC-001", "site_policy_diagnostic.v1"),
            ("SCHEMA-SITE-VALIDATION-002", "site_validation.v2"),
        ]:
            self.assertIn([registry_id, f"fss.{name}", f"schemas/{name}.json"], [row[:3] for row in rows])
        self.assertIn(
            ["SCHEMA-TWIN-COMPILE-001", "fss.twin_compile.v1", "schemas/twin_compile.v1.json"],
            [row[:3] for row in rows],
        )
        self.assertIn(
            ["SCHEMA-CAPABILITY-EVIDENCE-001", "fss.capability_evidence.v1",
             "schemas/capability_evidence.v1.json"],
            [row[:3] for row in rows],
        )
        self.assertIn(
            ["SCHEMA-PACKAGE-PROPOSAL-REVIEW-001", "fss.package_proposal_review.v1",
             "schemas/package_proposal_review.v1.json"],
            [row[:3] for row in rows],
        )
        crosswalk = json.loads((ROOT / "architecture/operation_crosswalk.json").read_bytes())
        payloads = crosswalk["reference_operational_payloads"]
        self.assertEqual(set(payloads), {"AOP-005", "AOP-006", "AOP-007", "AOP-008"})
        for operation, expected in {
            "AOP-005": [
                "fss.agent_ops_cameras.v1", "fss.agent_ops_graph.v1", "fss.agent_ops_fusion.v1",
                "fss.agent_ops_holds.v1", "fss.agent_ops_privacy_masks.v1",
                "fss.agent_hydration_h2.v1", "fss.agent_hydration_h2.v2", "fss.agent_hydration_h3.v1",
            ],
            "AOP-006": ["fss.agent_ops_probe_detect.v1", "fss.agent_ops_probe_corroborate.v1"],
            "AOP-007": ["fss.agent_ops_intent_plan.v1"],
            "AOP-008": ["fss.agent_ops_intent_commit.v1"],
        }.items():
            self.assertCountEqual(payloads[operation], expected)
            for name in expected:
                owners = [row[2] for row in rows if len(row) >= 3 and row[1] == name]
                self.assertEqual(owners, ["CLI output"], name)
        for kind in ("plan", "preview"):
            name = f"site_probe_{kind}.v1"
            path = f"schemas/{name}.json"
            self.assertIn(
                [f"SCHEMA-SITE-PROBE-{kind.upper()}-001", f"fss.{name}", path],
                [row[:3] for row in rows],
            )
            schema = json.loads((ROOT / path).read_bytes())
            self.assertEqual(schema["properties"]["schema"]["const"], f"fss.{name}")
            self.assertIn("authentication", schema["required"])
        self.assertGreater(summary["known_active_ids"], 800)
        self.assertGreaterEqual(summary["tombstone_ids"], 14)


class TestFailClosedOnMissingAndCorruptFiles(unittest.TestCase):
    """Verifies fail-closed behavior on missing or corrupt files."""

    def test_planted_missing_architecture_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/invariants.json"
            target.unlink()

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            missing_findings = [f for f in findings if f.code == ERR_MISSING_FILE]
            self.assertGreaterEqual(len(missing_findings), 1)
            self.assertTrue(any("architecture/invariants.json" in f.file for f in missing_findings))

    def test_planted_missing_registry_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "registries/INVARIANTS.md"
            target.unlink()

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            missing_findings = [f for f in findings if f.code == ERR_MISSING_FILE]
            self.assertGreaterEqual(len(missing_findings), 1)
            self.assertTrue(any("registries/INVARIANTS.md" in f.file for f in missing_findings))

    def test_planted_corrupt_json_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            target.unlink()
            target.write_text("{\n  \"schema\": \"fss.agent_operations.v1\",\n  BROKEN_JSON", encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            corrupt_findings = [f for f in findings if f.code == ERR_CORRUPT_FILE]
            self.assertGreaterEqual(len(corrupt_findings), 1)
            self.assertTrue(any("architecture/agent_operations.json" in f.file for f in corrupt_findings))

    def test_planted_corrupt_toml_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/operation_cost_registry.toml"
            target.unlink()
            target.write_text("schema = [unclosed bracket", encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            corrupt_findings = [f for f in findings if f.code == ERR_CORRUPT_FILE]
            self.assertGreaterEqual(len(corrupt_findings), 1)
            self.assertTrue(any("architecture/operation_cost_registry.toml" in f.file for f in corrupt_findings))

    def test_planted_corrupt_stable_id_index_fails_closed(self) -> None:
        """Verifies that an exception loading the stable-ID repository index fails closed."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            with unittest.mock.patch(
                "stable_id_audit._load_repository_index",
                side_effect=stable_id_audit.AuditError(
                    "ERR-STABLE-ID-INDEX-CORRUPT", "simulated corrupt stable-ID index"
                ),
            ):
                is_valid, findings, _ = validate_consistency(repo)
                self.assertFalse(is_valid)
                corrupt_findings = [f for f in findings if f.code == ERR_CORRUPT_FILE]
                self.assertGreaterEqual(len(corrupt_findings), 1)
                self.assertTrue(
                    any("failed to load stable-ID repository index" in f.message for f in corrupt_findings)
                )

    def test_planted_removed_stable_id_index_fails_closed(self) -> None:
        """Verifies that an empty/removed stable-ID index fails closed rather than passing silently."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            with unittest.mock.patch(
                "stable_id_audit._load_repository_index",
                return_value=stable_id_audit.RepositoryIndex(),
            ):
                is_valid, findings, _ = validate_consistency(repo)
                self.assertFalse(is_valid)
                corrupt_findings = [f for f in findings if f.code == ERR_CORRUPT_FILE]
                self.assertGreaterEqual(len(corrupt_findings), 1)
                self.assertTrue(
                    any("stable-ID repository index is empty" in f.message for f in corrupt_findings)
                )


class TestIdentifierPresenceAndCount(unittest.TestCase):
    """Verifies detection of missing identifiers and count mismatches."""

    def test_planted_missing_identifier_in_architecture_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/invariants.json"
            raw_data = json.loads((ROOT / "architecture/invariants.json").read_text(encoding="utf-8"))
            raw_data["invariants"] = [inv for inv in raw_data["invariants"] if inv.get("id") != "INV-001"]
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            missing_findings = [f for f in findings if f.code == ERR_MISSING_IDENTIFIER]
            count_findings = [f for f in findings if f.code == ERR_COUNT_MISMATCH]
            self.assertTrue(any("INV-001" in f.message for f in missing_findings))
            self.assertGreaterEqual(len(count_findings), 1)

    def test_planted_missing_identifier_in_registry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "registries/INVARIANTS.md"
            lines = (ROOT / "registries/INVARIANTS.md").read_text(encoding="utf-8").splitlines()
            filtered_lines = [line for line in lines if "`INV-001`" not in line]
            target.unlink()
            target.write_text("\n".join(filtered_lines), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            missing_findings = [f for f in findings if f.code == ERR_MISSING_IDENTIFIER]
            count_findings = [f for f in findings if f.code == ERR_COUNT_MISMATCH]
            self.assertTrue(any("INV-001" in f.message for f in missing_findings))
            self.assertGreaterEqual(len(count_findings), 1)

    def test_planted_extra_unregistered_identifier_in_registry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "registries/PUBLICATION_PRIMITIVES.md"
            content = (ROOT / "registries/PUBLICATION_PRIMITIVES.md").read_text(encoding="utf-8")
            extra_row = "| `PUB-PRIM-099` | dummy_primitive | local | verified | None | Dummy description |"
            content += f"\n{extra_row}\n"
            target.unlink()
            target.write_text(content, encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            missing_findings = [f for f in findings if f.code == ERR_MISSING_IDENTIFIER]
            count_findings = [f for f in findings if f.code == ERR_COUNT_MISMATCH]
            self.assertTrue(any("PUB-PRIM-099" in f.message for f in missing_findings))
            self.assertGreaterEqual(len(count_findings), 1)


class TestContradictedMetadata(unittest.TestCase):
    """Verifies detection of contradictory metadata between architecture and registry."""

    def test_planted_contradicted_qualification_lane_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/release_qualification.json"
            raw_data = json.loads((ROOT / "architecture/release_qualification.json").read_text(encoding="utf-8"))
            raw_data["lanes"][0]["scope"] = "planted_contradicted_scope"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            contra_findings = [f for f in findings if f.code == ERR_CONTRADICTED_METADATA]
            self.assertTrue(any("scope mismatch" in f.message for f in contra_findings))

    def test_planted_contradicted_agent_operation_mode_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            raw_data = json.loads((ROOT / "architecture/agent_operations.json").read_text(encoding="utf-8"))
            raw_data["operations"][0]["mode"] = "planted_wrong_mode"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            contra_findings = [f for f in findings if f.code == ERR_CONTRADICTED_METADATA]
            self.assertTrue(any("mode mismatch" in f.message for f in contra_findings))

    def test_planted_contradicted_view_tokens_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_views.json"
            raw_data = json.loads((ROOT / "architecture/agent_views.json").read_text(encoding="utf-8"))
            raw_data["views"][0]["targetTokens"] = 999999
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            contra_findings = [f for f in findings if f.code == ERR_CONTRADICTED_METADATA]
            self.assertTrue(any("targetTokens mismatch" in f.message for f in contra_findings))

    def test_planted_contradicted_algorithm_exactness_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["exactness"] = "heuristic"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            contra_findings = [f for f in findings if f.code == ERR_CONTRADICTED_METADATA]
            self.assertTrue(any("exactness mismatch" in f.message for f in contra_findings))


class TestDanglingReferences(unittest.TestCase):
    """Verifies detection of dangling cross-entity references."""

    def test_planted_dangling_capability_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            raw_data = json.loads((ROOT / "architecture/agent_operations.json").read_text(encoding="utf-8"))
            raw_data["operations"][0]["requiredCapabilities"] = ["CAP-NONEXISTENT-999"]
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            dangling_findings = [f for f in findings if f.code == ERR_DANGLING_REFERENCE]
            self.assertTrue(any("CAP-NONEXISTENT-999" in f.message for f in dangling_findings))

    def test_planted_dangling_view_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            raw_data = json.loads((ROOT / "architecture/agent_operations.json").read_text(encoding="utf-8"))
            raw_data["operations"][0]["defaultView"] = "AVIEW-NONEXISTENT-999"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            dangling_findings = [f for f in findings if f.code == ERR_DANGLING_REFERENCE]
            self.assertTrue(any("AVIEW-NONEXISTENT-999" in f.message for f in dangling_findings))

    def test_planted_dangling_gate_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_views.json"
            raw_data = json.loads((ROOT / "architecture/agent_views.json").read_text(encoding="utf-8"))
            raw_data["views"][0]["gate"] = "QL-NONEXISTENT-999"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            dangling_findings = [f for f in findings if f.code == ERR_DANGLING_REFERENCE]
            self.assertTrue(any("QL-NONEXISTENT-999" in f.message for f in dangling_findings))


class TestTombstoneUsage(unittest.TestCase):
    """Verifies detection of active components referencing tombstoned identifiers."""

    def test_planted_tombstoned_gate_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            raw_data = json.loads((ROOT / "architecture/agent_operations.json").read_text(encoding="utf-8"))
            raw_data["operations"][0]["gate"] = "SCHEMA-DOMAIN-TOMBSTONE-001"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            tombstone_findings = [f for f in findings if f.code == ERR_TOMBSTONE_IN_USE]
            self.assertTrue(any("SCHEMA-DOMAIN-TOMBSTONE-001" in f.message for f in tombstone_findings))

    def test_planted_tombstoned_capability_reference_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/agent_operations.json"
            raw_data = json.loads((ROOT / "architecture/agent_operations.json").read_text(encoding="utf-8"))
            raw_data["operations"][0]["requiredCapabilities"] = ["ERR-OP-PRECONDITION-FAILED-001"]
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            tombstone_findings = [f for f in findings if f.code == ERR_TOMBSTONE_IN_USE]
            self.assertTrue(any("ERR-OP-PRECONDITION-FAILED-001" in f.message for f in tombstone_findings))


class TestUnregisteredRustArtifacts(unittest.TestCase):
    """Verifies detection of unregistered schemas or digest domains via schema_validate reuse."""

    def test_planted_unregistered_schema_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            unregistered_file = repo / "schemas/fss.planted_unregistered_schema.v1.json"
            schema_payload = {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://schemas.fss.org/fss.planted_unregistered_schema.v1.json",
                "title": "PlantedUnregisteredSchema",
                "type": "object",
            }
            unregistered_file.write_text(json.dumps(schema_payload), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            unregistered_findings = [
                f for f in findings if f.code in (ERR_UNREGISTERED_RUST_IDENTIFIER, ERR_MISSING_IDENTIFIER)
            ]
            self.assertTrue(any("fss.planted_unregistered_schema.v1.json" in f.message for f in unregistered_findings))


class TestAdversarialConsistencyDefects(unittest.TestCase):
    """Failing-first planted negative tests verifying fixes for all review-529 defect findings."""

    def test_broad_except_continues_with_partial_data_emitting_spurious_dangling_errors(self) -> None:
        """Finding 1 (CRITICAL fail-open): Proves that a failure in stable_id_audit._load_repository_index
        fails closed immediately and does not emit spurious downstream dangling reference errors."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            with unittest.mock.patch(
                "stable_id_audit._load_repository_index",
                side_effect=RuntimeError("simulated unreadable index"),
            ):
                is_valid, findings, _ = validate_consistency(repo)
                self.assertFalse(is_valid)

                corrupt_findings = [f for f in findings if f.code == ERR_CORRUPT_FILE]
                self.assertGreaterEqual(len(corrupt_findings), 1)

                dangling_findings = [f for f in findings if f.code == ERR_DANGLING_REFERENCE]
                self.assertEqual(
                    len(dangling_findings),
                    0,
                    f"Checker continued on partial state and emitted {len(dangling_findings)} spurious dangling errors",
                )

    def test_tombstoned_operation_accepted_in_agent_operating_model(self) -> None:
        """Finding 2 (HIGH): Proves that Section 3.10 enforces tombstoned_ids checks on operationRefs."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/agent_operations.json"
            data = json.loads(target_json.read_text(encoding="utf-8"))
            op_id = data["operations"][0]["id"]
            original_status = data["operations"][0]["status"]
            data["operations"][0]["status"] = "tombstone"
            target_json.unlink()
            target_json.write_text(json.dumps(data), encoding="utf-8")

            target_md = repo / "registries/AGENT_OPERATIONS.md"
            lines = target_md.read_text(encoding="utf-8").splitlines()
            # Operation IDs also occur in prose. Mutate only the row with this exact ID.
            matches = 0
            for index, line in enumerate(lines):
                parts = line.strip().split("|")
                if len(parts) < 4 or parts[0] or parts[-1] or parts[1].strip() != f"`{op_id}`":
                    continue
                self.assertEqual(parts[-2].strip(), f"`{original_status}`")
                parts[-2] = " `tombstone` "
                lines[index] = "|".join(parts)
                matches += 1
            self.assertEqual(matches, 1, f"expected one registry row for {op_id}")
            target_md.unlink()
            target_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)

            tomb_findings = [
                f for f in findings
                if f.code == ERR_TOMBSTONE_IN_USE
                and f.file == "architecture/agent_operating_model.json"
                and op_id in f.message
            ]
            self.assertGreaterEqual(
                len(tomb_findings),
                1,
                f"Tombstoned operation '{op_id}' in agent_operating_model.json was accepted without ERR_TOMBSTONE_IN_USE",
            )

    def test_vacuous_pass_on_empty_registry_rejected(self) -> None:
        """Finding 3 (HIGH): Proves that an empty architecture array and empty markdown table fail closed."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/franken_imports.json"
            target_json.unlink()
            target_json.write_text(json.dumps({"schema": "fss.franken_imports.v1", "imports": []}), encoding="utf-8")

            target_md = repo / "registries/IMPORTS.md"
            target_md.unlink()
            target_md.write_text("# Franken imports registry\n\n| ID | Import | Source |\n|---|---|---|\n", encoding="utf-8")

            is_valid, findings, summary = validate_consistency(repo)
            self.assertFalse(is_valid)
            imp_findings = [f for f in findings if "IMPORTS" in f.file or "imports" in f.file]
            self.assertGreaterEqual(
                len(imp_findings),
                1,
                "Completely empty imports registry was accepted vacuously with 0 findings",
            )

    def test_missing_root_key_in_architecture_file_rejected(self) -> None:
        """Finding 3 (HIGH): Proves that a missing mandatory root collection key fails closed."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/invariants.json"
            target_json.unlink()
            target_json.write_text(json.dumps({"schema": "fss.invariants.v1"}), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            inv_findings = [f for f in findings if f.file == "architecture/invariants.json"]
            self.assertGreaterEqual(
                len(inv_findings),
                1,
                "Missing 'invariants' root key was accepted without error",
            )

    def test_duplicate_markdown_identifier_fails(self) -> None:
        """Finding 4 (HIGH): Proves that duplicate IDs in markdown tables are detected."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_md = repo / "registries/INVARIANTS.md"
            content = target_md.read_text(encoding="utf-8")
            dup_row = "| `INV-001` | Duplicate exact invariant | normative |"
            target_md.unlink()
            target_md.write_text(content + "\n" + dup_row + "\n", encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            inv_findings = [f for f in findings if "invariants" in f.file or "INVARIANTS" in f.file]
            self.assertGreaterEqual(
                len(inv_findings),
                1,
                "Duplicate INV-001 in registries/INVARIANTS.md was silently swallowed without detection",
            )

    def test_duplicate_architecture_identifier_fails(self) -> None:
        """Finding 4 (HIGH): Proves that duplicate IDs in architecture JSON arrays are detected."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/agent_operations.json"
            data = json.loads(target_json.read_text(encoding="utf-8"))
            data["operations"].append(data["operations"][0].copy())
            target_json.unlink()
            target_json.write_text(json.dumps(data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            dup_findings = [
                f for f in findings
                if f.code == ERR_COUNT_MISMATCH and "duplicate identifier" in f.message
            ]
            self.assertGreaterEqual(
                len(dup_findings),
                1,
                "Duplicate operation in architecture/agent_operations.json was not detected",
            )

    def test_parse_markdown_table_rows_skips_spaced_delimiter_rows(self) -> None:
        """Finding 6 (MEDIUM): Proves that spaced delimiter rows are not parsed into data rows."""
        sample_table = (
            "# Sample table\n\n"
            "| ID | Name | Status |\n"
            "| --- | :---: | ---: |\n"
            "| `INV-001` | Test invariant | normative |\n"
        )
        rows = parse_markdown_table_rows(sample_table)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], ["ID", "Name", "Status"])
        self.assertEqual(rows[1], ["INV-001", "Test invariant", "normative"])

    def test_contradicted_semantic_objects_fails(self) -> None:
        """Finding 5 (HIGH): Proves that sub-registries in agent_contracts.json are cross-checked."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/agent_contracts.json"
            data = json.loads(target_json.read_text(encoding="utf-8"))
            data["semanticObjects"]["MissionContract"] = "fss.planted_wrong_schema.v1"
            target_json.unlink()
            target_json.write_text(json.dumps(data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            schema_findings = [
                f for f in findings
                if f.code == ERR_CONTRADICTED_METADATA and "MissionContract" in f.message
            ]
            self.assertGreaterEqual(
                len(schema_findings),
                1,
                "Contradicted semanticObject schema in agent_contracts.json was not detected",
            )

    def test_unregistered_crate_in_topology_fails(self) -> None:
        """Finding 5 (HIGH): Proves that crate_topology.json is cross-checked against crates/ on disk."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            unreg_crate = repo / "crates/fss-planted-unregistered"
            unreg_crate.mkdir(parents=True)
            (unreg_crate / "Cargo.toml").write_text(
                '[package]\nname = "fss-planted-unregistered"\nversion = "0.0.1"\nedition = "2024"\n',
                encoding="utf-8",
            )

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            crate_findings = [
                f for f in findings
                if f.code == ERR_MISSING_IDENTIFIER and "fss-planted-unregistered" in f.message
            ]
            self.assertGreaterEqual(
                len(crate_findings),
                1,
                "Unregistered crate on disk was not detected by crate_topology cross-check",
            )

    def test_tombstoned_gate_in_publication_primitives_fails(self) -> None:
        """Finding 5 (HIGH): Proves that gate references in publication_primitives are validated."""
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))

            target_json = repo / "architecture/publication_primitives.json"
            data = json.loads(target_json.read_text(encoding="utf-8"))
            data["primitives"][0]["gate"] = "SCHEMA-DOMAIN-TOMBSTONE-001"
            target_json.unlink()
            target_json.write_text(json.dumps(data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            tomb_findings = [
                f for f in findings
                if f.code == ERR_TOMBSTONE_IN_USE and "SCHEMA-DOMAIN-TOMBSTONE-001" in f.message
            ]
            self.assertGreaterEqual(
                len(tomb_findings),
                1,
                "Tombstoned gate in publication_primitives.json was not detected",
            )


class TestCliInvocation(unittest.TestCase):
    """Verifies the CLI interface: exit codes, text output, JSON output, and report saving."""

    def test_cli_text_output_passes_on_live_repo(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/architecture_registry_consistency.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
        self.assertIn("[PASS] Architecture/registry consistency audit passed", proc.stdout)

    def test_cli_json_flag_passes_on_live_repo(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/architecture_registry_consistency.py"), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "passed")
        self.assertEqual(data["summary"]["status"], "pass")
        self.assertEqual(len(data["findings"]), 0)

    def test_cli_format_json_passes_on_live_repo(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/architecture_registry_consistency.py"), "--format", "json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "passed")

    def test_cli_report_output(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            report_path = Path(td) / "report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/architecture_registry_consistency.py"),
                    "--report",
                    str(report_path),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"CLI failed: {proc.stderr}")
            self.assertTrue(report_path.is_file())
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "passed")
            self.assertEqual(len(data["findings"]), 0)


class TestGraphAlgorithmRegistryConsistency(unittest.TestCase):
    """Verifies row-by-row consistency for graph algorithm projections and witnesses (fss-x4a.30.92)."""

    def test_planted_unregistered_graph_projection_in_json_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["projection"] = ["UnregisteredProjectionGraph"]
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            proj_findings = [f for f in findings if f.code == ERR_GRAPH_UNREGISTERED_PROJECTION]
            self.assertGreaterEqual(len(proj_findings), 1)
            self.assertTrue(any("UnregisteredProjectionGraph" in f.message for f in proj_findings))

    def test_planted_unregistered_graph_projection_in_markdown_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "registries/GRAPH_ALGORITHMS.md"
            text = (ROOT / "registries/GRAPH_ALGORITHMS.md").read_text(encoding="utf-8")
            text = text.replace("`SensorCoverageGraph`", "`NonexistentProjectionGraph`", 1)
            target.unlink()
            target.write_text(text, encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            proj_findings = [f for f in findings if f.code == ERR_GRAPH_UNREGISTERED_PROJECTION]
            self.assertGreaterEqual(len(proj_findings), 1)
            self.assertTrue(any("NonexistentProjectionGraph" in f.message for f in proj_findings))

    def test_graph_evidence_must_name_existing_repository_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw = json.loads(target.read_text(encoding="utf-8"))
            rows = {row["id"]: row for row in raw["algorithms"]}
            rows["ALG-SETCOVER-001"]["evidence"] = []
            rows["ALG-SUBMOD-001"]["evidence"] = [
                "crates/missing.rs", "crates", str(ROOT / "README.md"),
                "architecture/../README.md", None,
            ]
            target.unlink()
            target.write_text(json.dumps(raw), encoding="utf-8")
            valid, findings, _ = validate_consistency(repo)
            self.assertFalse(valid)
            self.assertEqual(
                {f.location for f in findings if f.code == ERR_DANGLING_REFERENCE},
                {"#/algorithms/ALG-SETCOVER-001/evidence",
                 *(f"#/algorithms/ALG-SUBMOD-001/evidence/{i}" for i in range(5))},
            )

    def test_tie_policy_must_be_versioned_and_agree_with_the_witness_policy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw = json.loads(target.read_text(encoding="utf-8"))
            rows = {row["id"]: row for row in raw["algorithms"]}
            del rows["ALG-MATCH-001"]["tieBreakPolicyId"]
            rows["ALG-MULTIMATCH-001"]["tieBreakPolicyId"] = rows["ALG-SP-001"]["tieBreakPolicyId"]
            rows["ALG-SETCOVER-001"]["tieBreakPolicyId"] = "tie:unspecified"
            target.unlink()
            target.write_text(json.dumps(raw), encoding="utf-8")

            valid, findings, _ = validate_consistency(repo)
            self.assertFalse(valid)
            self.assertEqual(
                {f.location for f in findings if f.code == ERR_GRAPH_MISSING_TIE_BREAK},
                {f"#/algorithms/{aid}/tieBreakPolicyId" for aid in
                 ("ALG-MATCH-001", "ALG-MULTIMATCH-001", "ALG-SETCOVER-001")},
            )

    def test_planted_missing_graph_tie_break_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["tieBreak"] = ""
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            tb_findings = [f for f in findings if f.code == ERR_GRAPH_MISSING_TIE_BREAK]
            self.assertGreaterEqual(len(tb_findings), 1)
            self.assertTrue(any(raw_data["algorithms"][0]["id"] in f.location for f in tb_findings))

    def test_planted_non_deterministic_graph_tie_break_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["tieBreak"] = "arbitrary random pick"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            tb_findings = [f for f in findings if f.code == ERR_GRAPH_MISSING_TIE_BREAK]
            self.assertGreaterEqual(len(tb_findings), 1)

    def test_planted_missing_complexity_witness_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["complexityWitness"] = ""
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            cw_findings = [f for f in findings if f.code == ERR_GRAPH_MISSING_COMPLEXITY_WITNESS]
            self.assertGreaterEqual(len(cw_findings), 1)

    def test_planted_missing_output_size_witness_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0].pop("outputSizeWitness", None)
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            ow_findings = [f for f in findings if f.code == ERR_GRAPH_MISSING_OUTPUT_WITNESS]
            self.assertGreaterEqual(len(ow_findings), 1)

    def test_planted_graph_projection_mirror_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "registries/GRAPH_ALGORITHMS.md"
            text = (ROOT / "registries/GRAPH_ALGORITHMS.md").read_text(encoding="utf-8")
            text = text.replace(
                "`SensorCoverageGraph`, `DeviceFailureGraph`, `EvidenceClaimGraph`",
                "`SensorCoverageGraph`",
                1,
            )
            target.unlink()
            target.write_text(text, encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            mismatch_findings = [f for f in findings if f.code == ERR_GRAPH_PROJECTION_MISMATCH]
            self.assertGreaterEqual(len(mismatch_findings), 1)
            self.assertTrue(any("ALG-BRIDGE-001" in f.location for f in mismatch_findings))

    def test_planted_graph_algorithm_stable_id_renumbered_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            target = repo / "architecture/graph_algorithms.json"
            raw_data = json.loads((ROOT / "architecture/graph_algorithms.json").read_text(encoding="utf-8"))
            raw_data["algorithms"][0]["id"] = "ALG-DYNCONN-002"
            target.unlink()
            target.write_text(json.dumps(raw_data), encoding="utf-8")

            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            drift_findings = [f for f in findings if f.code == ERR_GRAPH_STABLE_ID_DRIFT]
            self.assertGreaterEqual(len(drift_findings), 1)



class TestAgentContractDriftRecords(unittest.TestCase):
    """architecture/agent_contracts.json `drifts` are validated, not free-form (fss-x4a.30.82.14)."""

    def _write_agent_contracts(self, repo: Path, mutate) -> None:
        target = repo / "architecture/agent_contracts.json"
        raw = json.loads((ROOT / "architecture/agent_contracts.json").read_text(encoding="utf-8"))
        mutate(raw)
        target.unlink()
        target.write_text(json.dumps(raw), encoding="utf-8")

    def test_live_h2_drift_records_present_and_valid(self) -> None:
        raw = json.loads((ROOT / "architecture/agent_contracts.json").read_text(encoding="utf-8"))
        fields = {(d["target"], d["field"]) for d in raw["drifts"]}
        self.assertIn(("H2DecisionArtifact", "applied_redaction_transform"), fields)
        self.assertIn(("H2DecisionArtifact", "privacy_class"), fields)
        _, findings, _ = validate_consistency(ROOT)
        self.assertEqual([f for f in findings if f.file == "architecture/agent_contracts.json" and "/drifts" in f.location], [])

    def test_drifts_not_a_list_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, lambda raw: raw.__setitem__("drifts", {"target": "x"}))
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CORRUPT_FILE and f.location == "#/drifts" for f in findings))

    def test_drift_missing_required_field_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, lambda raw: raw["drifts"][0].pop("reason"))
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CORRUPT_FILE and f.location == "#/drifts/0/reason" for f in findings))

    def test_drift_empty_target_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, lambda raw: raw["drifts"][1].__setitem__("target", "  "))
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CORRUPT_FILE and f.location == "#/drifts/1/target" for f in findings))

    def test_drift_unknown_status_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, lambda raw: raw["drifts"][0].__setitem__("status", "registered"))
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location == "#/drifts/0/status" for f in findings))

    def test_duplicate_drift_target_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, lambda raw: raw["drifts"].append(dict(raw["drifts"][0])))
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and "duplicate drift" in f.message for f in findings))

    def test_live_resolved_drifts_carry_resolutions(self) -> None:
        raw = json.loads((ROOT / "architecture/agent_contracts.json").read_text(encoding="utf-8"))
        resolved = [d for d in raw["drifts"] if d["status"] == "resolved"]
        self.assertGreater(len(resolved), 0)
        for drift in resolved:
            self.assertTrue(drift.get("resolution", "").strip(), drift["target"])
        for key in ("meaningfulDeltaComparison", "evidenceAnchorProjection", "consequenceSeverityScale", "attentionScales", "worldPlausibilityRule", "viewSectionCarriers", "followPageProjection"):
            self.assertIn(key, raw)

    def test_resolved_drift_without_resolution_fails_closed(self) -> None:
        def mutate(raw) -> None:
            drift = next(d for d in raw["drifts"] if d["status"] == "resolved")
            drift["resolution"] = " "

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CORRUPT_FILE and f.location.endswith("/resolution") for f in findings))

    def test_consequence_scale_diverging_from_renderer_fails_closed(self) -> None:
        def mutate(raw) -> None:
            raw["consequenceSeverityScale"]["levels"][3]["consequenceClass"] = "high"

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location == "#/consequenceSeverityScale/levels/3" for f in findings))

    def test_anchor_projection_missing_a_schema_field_fails_closed(self) -> None:
        def mutate(raw) -> None:
            raw["evidenceAnchorProjection"]["fields"] = [
                f for f in raw["evidenceAnchorProjection"]["fields"] if f["schemaField"] != "policyEpoch"
            ]

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location == "#/evidenceAnchorProjection/fields" for f in findings))

    def test_anchor_projection_wrong_source_fails_closed(self) -> None:
        def mutate(raw) -> None:
            for field in raw["evidenceAnchorProjection"]["fields"]:
                if field["schemaField"] == "observationEpoch":
                    field["source"] = "privacy_epoch"

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location.startswith("#/evidenceAnchorProjection/fields/") for f in findings))

    def test_hydration_epoch_cannot_be_taken_from_the_policy_epoch(self) -> None:
        def mutate(raw) -> None:
            raw["evidenceAnchorProjection"]["exactHydrationInterchange"]["source"] = "LedgerAnchor.policy_epoch"

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            valid, findings, _ = validate_consistency(repo)
            self.assertFalse(valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA
                                and f.location == "#/evidenceAnchorProjection/exactHydrationInterchange"
                                for f in findings))

    def test_anchor_projection_checks_each_tuple_and_the_actual_search_route(self) -> None:
        renderer = (ROOT / "crates/fss-cli/src/agent_json.rs").read_text(encoding="utf-8")
        contracts = json.loads((ROOT / "architecture/agent_contracts.json").read_text(encoding="utf-8"))
        fields = contracts["evidenceAnchorProjection"]["fields"]
        self.assertEqual(anchor_projection_errors(renderer, fields), [])
        cases = [
            ("observationEpoch", '("observationEpoch", value.ledger_epoch.to_string()),', ""),
            ("observationEpoch", '("observationEpoch", value.ledger_epoch', '("observationEpoch", value.policy_epoch'),
            ("adapterEpoch", '("adapterEpoch", value.adapter_registry_epoch', '("adapterEpoch", value.schema_epoch'),
            ("authorityRoot", '("authorityRoot", digest(value.state_root)),',
             '("authorityRoot", digest(value.state_root)), ("authorityRoot", "null".to_owned()),'),
            ("streamGeneration", '"streamGeneration",\n                DEPLOYMENT_SCOPE_ANCHOR',
             '"deviceGeneration",\n                DEPLOYMENT_SCOPE_ANCHOR'),
            ("calibrationGeneration", '("calibrationGeneration", "null".to_owned())',
             '("calibrationGeneration", optional_string(search_generation))'),
            ("searchGeneration", "evidence_anchor_with_search(value, None)", 'evidence_anchor_with_search(value, Some("forced"))'),
            ("searchGeneration", "evidence_anchor_with_search(value, None)", "other_anchor(value)"),
            ("searchGeneration", "optional_string(search_generation)", '"null".to_owned()'),
            ("searchGeneration", "exact_anchor(&value.input_anchor)", "evidence_anchor(&value.input_anchor)"),
            ("searchGeneration", "let mut output = evidence_anchor(value);",
             'let mut output = evidence_anchor_with_search(value, Some("forced"));'),
            ("searchGeneration", r'\"privacyEpoch\":{}}}", value.privacy_epoch',
             r'\"privacyEpoch\":{}}}", value.policy_epoch'),
            ("searchGeneration", "if search_generation.is_some() {", "if false {"),
            ("searchGeneration", "evidence_anchor_with_search(&value.input_anchor, search_generation)",
             "evidence_anchor(&value.input_anchor)"),
            ("searchGeneration", "response_envelope_with_search(value, affordances, None)",
             'response_envelope_with_search(value, affordances, Some("forced"))'),
            ("searchGeneration", 'map_or_else(|| "null".to_owned(), evidence_anchor)',
             'map_or_else(|| "null".to_owned(), |a| evidence_anchor_with_search(a, search_generation))'),
        ]
        for key, original, replacement in cases:
            with self.subTest(field=key, replacement=replacement):
                self.assertEqual(renderer.count(original), 1)
                # A matching expression outside the renderer cannot repair the broken one.
                altered = renderer.replace(original, replacement, 1)
                altered += f"\nfn unrelated() {{\n    {original}\n}}\n"
                errors = anchor_projection_errors(altered, fields)
                self.assertIn(key, {fields[i]["schemaField"] for i, _ in errors}, errors)

    def test_consumed_generation_cannot_be_declared_as_output(self) -> None:
        def mutate(raw) -> None:
            fields = raw["evidenceAnchorProjection"]["fields"]
            search = next(f for f in fields if f["schemaField"] == "searchGeneration")
            search["whenConsumed"]["carrier"] = "response_envelope_with_search.outputAnchor"

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(
                f.code == ERR_CONTRADICTED_METADATA
                and f.location.startswith("#/evidenceAnchorProjection/fields/")
                and "searchGeneration" in f.message
                for f in findings
            ))

    def test_view_carriers_missing_a_required_section_fails_closed(self) -> None:
        def mutate(raw) -> None:
            raw["viewSectionCarriers"]["AVIEW-002"].pop("atRisk")

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location == "#/viewSectionCarriers/AVIEW-002" for f in findings))

    def test_unknown_anchor_position_claim_fails_closed(self) -> None:
        def mutate(raw) -> None:
            raw["meaningfulDeltaComparison"]["rules"][0]["claims"] = ["claim:deployment:not-emitted"]

        with tempfile.TemporaryDirectory() as td:
            repo = create_mock_repo(Path(td))
            self._write_agent_contracts(repo, mutate)
            is_valid, findings, _ = validate_consistency(repo)
            self.assertFalse(is_valid)
            self.assertTrue(any(f.code == ERR_CONTRADICTED_METADATA and f.location == "#/meaningfulDeltaComparison/rules/0/claims" for f in findings))


if __name__ == "__main__":
    unittest.main()
