#!/usr/bin/env python3
"""Unit, golden, determinism, fault, secret-redaction, and offline-bundle tests for REG-REPOSITORY-MANIFEST-001 (`fss-x4a.30.100`)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import repository_manifest_validator as rmv


def _sha_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _build_clean_snapshot_fixture(dst: Path) -> Path:
    """Create a self-contained clean-snapshot fixture repo covering all 75 normative files,
    all 8 mirrors, docs/deep-dives/INDEX.md, ADR skeleton, all 101 baseline Markdown paths,
    and an exact strict MANIFEST.sha256 + empty MANIFEST.delta.sha256."""
    real_manifest = json.loads((ROOT / "architecture/repository_manifest.json").read_text(encoding="utf-8"))
    needed = set(real_manifest["normative"]) | set(rmv.BASELINE_CORPUS_101)
    for rel in sorted(needed):
        src = ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    # Copy any additional deep-dives or ADRs linked from INDEX.md
    for extra_dir in ("docs/deep-dives", "docs/adr"):
        src_dir = ROOT / extra_dir
        if src_dir.is_dir():
            for p in src_dir.glob("*.md"):
                rel = p.relative_to(ROOT)
                target = dst / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    shutil.copy2(p, target)
    # Generate an exact strict layered manifest for the fixture snapshot
    rows: list[str] = []
    for p in sorted(dst.rglob("*")):
        if p.is_file():
            rel = p.relative_to(dst).as_posix()
            rows.append(f"{_sha_hex(p)}  {rel}")
    (dst / "MANIFEST.sha256").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (dst / "MANIFEST.delta.sha256").write_text("", encoding="utf-8")
    return dst


class TestRegRepositoryManifest001(unittest.TestCase):
    def test_documentation_owners_do_not_grant_release_or_directory_authority(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            expected = {
                "UPGRADE_LOG.md": ("historical_changelog", "DOC-061"),
                "standalone/fss-graph-integer/README.md": ("fixture_or_readme", "FSS-009"),
            }
            for path in expected:
                target = fx / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / path, target)
            other = "standalone/fss-graph-integer/UNREVIEWED.md"
            (fx / other).write_text("# separate note\n", encoding="utf-8")
            result = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            rows = {row["path"]: row for row in result["corpus_index"]["files"]}
            for path, assigned in expected.items():
                row = rows[path]
                self.assertEqual((row["authorityClass"], row["owner"]), assigned)
                self.assertEqual(row["readinessClaimCeiling"], "explanatory_non_authoritative")
                self.assertFalse(row["inNormativeManifest"])
            self.assertEqual([f["path"] for f in result["findings"] if f["code"] == rmv.ERR_UNOWNED_MD],
                             [other])

    def test_redundant_row_is_a_layer_error_in_both_integrity_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            row = (fx / "MANIFEST.sha256").read_bytes().splitlines(keepends=True)[0]
            (fx / "MANIFEST.delta.sha256").write_bytes(row)
            for mode in ("presence-with-drift-report", "strict"):
                with self.subTest(mode=mode):
                    result = rmv.validate_repository_manifest(fx, integrity_mode=mode, corpus_source="walk")
                    self.assertEqual(result["summary"]["status"], "fail")
                    self.assertTrue(any(f["code"] == rmv.ERR_MALFORMED
                                        and f["path"] == "MANIFEST.delta.sha256"
                                        and "redundant unchanged" in f["message"] for f in result["findings"]))

    def test_live_repo_presence_and_honest_strict_drift(self) -> None:
        res = rmv.validate_repository_manifest(
            ROOT,
            integrity_mode="presence-with-drift-report",
            corpus_source="git",
        )
        summary = res["summary"]
        self.assertEqual(summary["status"], "pass", res["findings"])
        self.assertEqual(summary["normativeCount"], 75)
        self.assertEqual(summary["baselineNormativeCount"], 74)
        self.assertEqual(summary["addedSinceBaseline"], ["architecture/dependencies.json"])
        self.assertEqual(summary["mirrorPairsChecked"], 8)
        self.assertEqual(summary["mirrorPairsIdentical"], 8)
        self.assertEqual(summary["baselineCorpus101Present"], 101)
        self.assertGreaterEqual(summary["markdownCorpusCount"], 101)
        self.assertTrue(summary["obligationCleanup"]["authoritativeInputsUnchanged"])
        # Strict mode must NEVER hide real layered-manifest digest drift if any exists on disk.
        strict_res = rmv.validate_repository_manifest(
            ROOT,
            integrity_mode="strict",
            corpus_source="git",
        )
        recorded_drifts = summary["negativeEvidence"]["layeredManifestDigestDrifts"]
        if recorded_drifts:
            self.assertEqual(strict_res["summary"]["status"], "fail")
            codes = {f["code"] for f in strict_res["findings"]}
            self.assertIn(rmv.ERR_INTEGRITY_DRIFT, codes)
        else:
            self.assertEqual(strict_res["summary"]["status"], "pass")

    def test_clean_snapshot_strict_pass_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            b1 = Path(td) / "b1"
            b2 = Path(td) / "b2"
            r1 = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            r2 = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            self.assertEqual(r1["summary"]["status"], "pass", r1["findings"])
            self.assertEqual(r1["summary"]["recordedDriftCount"], 0)
            self.assertEqual(r1["summary"], r2["summary"])

            rec1 = rmv.write_proof_bundle(r1, b1)
            rec2 = rmv.write_proof_bundle(r2, b2)
            self.assertEqual(rec1["bundleDigest"], rec2["bundleDigest"])
            for name in ("coverage_graph.json", "corpus_index.json", "findings.json", "summary.json", "receipt.json"):
                self.assertEqual((b1 / name).read_bytes(), (b2 / name).read_bytes())

            ok, errs = rmv.verify_bundle(b1)
            self.assertTrue(ok, errs)

    def test_planted_fault_matrix_all_diagnostic_families(self) -> None:
        # 1. Missing normative target file
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "architecture/decision_cards.json").unlink()
            res = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            self.assertEqual(res["summary"]["status"], "fail")
            self.assertIn(rmv.ERR_MISSING_FILE, {f["code"] for f in res["findings"]})

        # 2. Injected unowned root .md & unowned directory .md
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "ROGUE_UNOWNED_SPEC.md").write_text("# rogue\n", encoding="utf-8")
            (fx / "rogue_dir").mkdir()
            (fx / "rogue_dir/spec.md").write_text("# rogue\n", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            unowned = [f for f in res["findings"] if f["code"] == rmv.ERR_UNOWNED_MD]
            self.assertEqual(len(unowned), 2)

        # 3. Duplicate normative entry
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            mp = fx / "architecture/repository_manifest.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["normative"].append("README.md")
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_DUPLICATE_ENTRY, {f["code"] for f in res["findings"]})

        # 4. Path traversal inside normative array
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            mp = fx / "architecture/repository_manifest.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["normative"].append("../etc/passwd")
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_PATH_TRAVERSAL, {f["code"] for f in res["findings"]})

        # 5. Malformed JSON
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "architecture/repository_manifest.json").write_text("{BROKEN", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_MALFORMED, {f["code"] for f in res["findings"]})

        # 6. Unknown schema version v99
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            mp = fx / "architecture/repository_manifest.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["schema"] = "fss.repository_manifest.v99"
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_UNKNOWN_VERSION, {f["code"] for f in res["findings"]})

        # 7. Conflicting releaseAuthority
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            mp = fx / "architecture/repository_manifest.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["releaseAuthority"] = "github actions hosted runners"
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_CONFLICT, {f["code"] for f in res["findings"]})

        # 8. Drifted canonical root<->docs mirror
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "docs/DEPENDENCY_CONSTITUTION.md").write_text("# drifted\n", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_MIRROR_DRIFT, {f["code"] for f in res["findings"]})

        # 9. Dangling link & unindexed file in docs/deep-dives/INDEX.md
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            idx = fx / "docs/deep-dives/INDEX.md"
            idx.write_text(idx.read_text(encoding="utf-8") + "\n- [Ghost](NONEXISTENT_DEEP_DIVE.md)\n", encoding="utf-8")
            (fx / "docs/deep-dives/UNINDEXED_ORPHAN.md").write_text("# orphan\n", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            dangling = [f for f in res["findings"] if f["code"] == rmv.ERR_DANGLING_REF]
            self.assertEqual(len(dangling), 2, dangling)

        # 10. Missing ADR heading skeleton
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "docs/adr/ADR-0001-three-semantic-planes.md").write_text("# Broken ADR\n", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_MISSING_HEADING, {f["code"] for f in res["findings"]})

        # 11. Unauthorized status overclaim in non-authoritative prose
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "ROADMAP.md").write_text("# Roadmap\nrelease_authority: github_actions\n", encoding="utf-8")
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_STATUS_OVERCLAIM, {f["code"] for f in res["findings"]})

        # 12. Baseline removal fails without tombstone, succeeds when tombstoned
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            mp = fx / "architecture/repository_manifest.json"
            doc = json.loads(mp.read_text(encoding="utf-8"))
            doc["normative"].remove("docs/RESEARCH_LEDGER.md")
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res_no_tomb = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_BASELINE_REMOVAL, {f["code"] for f in res_no_tomb["findings"]})
            doc["tombstones"] = [{"path": "docs/RESEARCH_LEDGER.md", "reason": "superseded by ADR-9999"}]
            mp.write_text(json.dumps(doc), encoding="utf-8")
            res_tomb = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertNotIn(rmv.ERR_BASELINE_REMOVAL, {f["code"] for f in res_tomb["findings"]})

        # 13. Layered manifest digest tamper & unmanifested normative file
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            (fx / "README.md").write_text("# tampered bytes\n", encoding="utf-8")
            res_tamper = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            self.assertIn(rmv.ERR_INTEGRITY_DRIFT, {f["code"] for f in res_tamper["findings"]})
            # Drop README.md from MANIFEST.sha256 completely -> unmanifested even in drift-report mode
            lines = [ln for ln in (fx / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if not ln.endswith("  README.md")]
            (fx / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            res_unman = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            self.assertIn(rmv.ERR_UNMANIFESTED, {f["code"] for f in res_unman["findings"]})

    def test_secret_redaction_zero_leaked_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
            (fx / f"LEAK_{secret}.md").write_text("# leak\n", encoding="utf-8")
            bundle = Path(td) / "bundle"
            res = rmv.validate_repository_manifest(fx, integrity_mode="presence-with-drift-report", corpus_source="walk")
            rmv.write_proof_bundle(res, bundle)
            self.assertEqual(res["summary"]["status"], "fail")
            self.assertIn(rmv.ERR_SECRET_LEAK, {f["code"] for f in res["findings"]})
            for fn in ("coverage_graph.json", "corpus_index.json", "findings.json", "events.jsonl", "summary.json", "receipt.json"):
                raw = (bundle / fn).read_text(encoding="utf-8")
                self.assertNotIn(secret, raw, f"secret leaked into {fn}")
            ok, errs = rmv.verify_bundle(bundle)
            self.assertTrue(ok, errs)

    def test_offline_bundle_verifier_refuses_tamper_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            bundle = Path(td) / "bundle"
            res = rmv.validate_repository_manifest(fx, integrity_mode="strict", corpus_source="walk")
            rmv.write_proof_bundle(res, bundle)
            ok, errs = rmv.verify_bundle(bundle)
            self.assertTrue(ok, errs)

            # Tamper artifact bytes
            (bundle / "summary.json").write_text('{"tampered":true}\n', encoding="utf-8")
            ok_t, errs_t = rmv.verify_bundle(bundle)
            self.assertFalse(ok_t)
            self.assertTrue(any("digest mismatch" in e for e in errs_t), errs_t)

            # Path traversal in receipt artifacts
            rec = json.loads((bundle / "receipt.json").read_text(encoding="utf-8"))
            rec["artifacts"]["../escape.json"] = "sha256:" + "0" * 64
            (bundle / "receipt.json").write_text(json.dumps(rec), encoding="utf-8")
            ok_p, errs_p = rmv.verify_bundle(bundle)
            self.assertFalse(ok_p)
            self.assertTrue(any("unsafe or escaping" in e for e in errs_p), errs_p)

            # Symlink escape inside bundle dir
            bundle2 = Path(td) / "bundle2"
            outside = Path(td) / "outside.txt"
            outside.write_text("outside\n", encoding="utf-8")
            rmv.write_proof_bundle(res, bundle2)
            (bundle2 / "summary.json").unlink()
            os.symlink(outside, bundle2 / "summary.json")
            ok_s, errs_s = rmv.verify_bundle(bundle2)
            self.assertFalse(ok_s)
            self.assertTrue(any("unsafe or escaping" in e for e in errs_s), errs_s)

    def test_cli_roundtrip_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _build_clean_snapshot_fixture(Path(td) / "repo")
            bundle = Path(td) / "cli_bundle"
            p1 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/repository_manifest_validator.py"),
                    "validate",
                    "--repo-root",
                    str(fx),
                    "--integrity-mode",
                    "strict",
                    "--corpus-source",
                    "walk",
                    "--bundle-dir",
                    str(bundle),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            p2 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/repository_manifest_validator.py"),
                    "verify-bundle",
                    "--bundle-dir",
                    str(bundle),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)

            # Plant unowned root .md and verify non-zero CLI exit
            (fx / "UNOWNED_CLI_FAULT.md").write_text("# fault\n", encoding="utf-8")
            p3 = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/repository_manifest_validator.py"),
                    "validate",
                    "--repo-root",
                    str(fx),
                    "--integrity-mode",
                    "strict",
                    "--corpus-source",
                    "walk",
                    "--format",
                    "text",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p3.returncode, 1)
            self.assertIn(rmv.ERR_UNOWNED_MD, p3.stdout)


if __name__ == "__main__":
    unittest.main()
