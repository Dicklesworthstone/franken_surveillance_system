#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/manifest_audit.py"
spec = importlib.util.spec_from_file_location("manifest_audit", SCRIPT)
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestManifestAudit(unittest.TestCase):
    def test_effective_source_still_requires_policy_and_both_layers(self) -> None:
        # RC-T190. A base-only refusal is expected for a valid replacement
        # plus addition. The mirror check remains independent of either layer.
        spec = importlib.util.spec_from_file_location("policy", ROOT / "scripts/check-policy.py")
        assert spec is not None and spec.loader is not None
        policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(policy)
        with tempfile.TemporaryDirectory() as work:
            self.addCleanup(setattr, module, "ROOT", module.ROOT)
            root = module.ROOT = policy.ROOT = Path(work)
            guide = "LOCAL_QUALIFICATION_AND_RELEASE.md"
            canonical, mirror = root / guide, root / "docs" / guide
            mirror.parent.mkdir()
            base = root / "MANIFEST.sha256"
            delta = root / "MANIFEST.delta.sha256"
            canonical.write_bytes(b"earlier")
            base.write_text(f"{sha(canonical)}  {guide}\n", encoding="utf-8")
            canonical.write_bytes(b"current")
            mirror.write_bytes(canonical.read_bytes())
            changed = f"{sha(canonical)}  {guide}\n"
            added = f"{sha(mirror)}  docs/{guide}\n"
            delta.write_text(changed + added, encoding="utf-8")
            effective = module.audit(base, delta)
            self.assertEqual((effective["changedEntries"], effective["addedEntries"]), (1, 1))
            policy.validate_manifest()
            self.assertCountEqual(policy.errors, [
                f"manifest digest mismatch: {guide}", f"source file missing from manifest: docs/{guide}",
            ])
            for invalid in [changed, changed + added + added, changed + added.replace(sha(mirror), "0" * 64)]:
                delta.write_text(invalid, encoding="utf-8")
                with self.assertRaises(module.ManifestError):
                    module.audit(base, delta)
            with self.assertRaisesRegex(module.ManifestError, "missing manifest layer"):
                module.audit(base, root / "missing.delta")
            mirror.write_bytes(b"out of sync")
            delta.write_text(changed + f"{sha(mirror)}  docs/{guide}\n", encoding="utf-8")
            self.assertNotEqual(module.audit(base, delta)["effectiveRoot"], effective["effectiveRoot"])
            policy.errors.clear()
            policy.canonical_mirror_policy()
            self.assertIn(f"canonical/mirror drift: {guide} <-> docs/{guide}", policy.errors)

    def test_only_canonical_source_names_can_appear_in_either_layer(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            for name in ("MANIFEST.sha256", "MANIFEST.delta.sha256"):
                path = Path(temporary) / name
                for relative in ("./a", "x//a", "x/./a", "x/../a", "a/", "/a", "C:/a",
                                 "x\\a", ".", "a\0b", "MANIFEST.sha256", "MANIFEST.delta.sha256",
                                 "target/cache", "website/.next/output"):
                    with self.subTest(layer=name, relative=relative):
                        path.write_text(f"{'0' * 64}  {relative}\n", encoding="utf-8")
                        with self.assertRaisesRegex(module.ManifestError, name):
                            module.parse_manifest(path)

    def test_unreadable_and_empty_inputs_are_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / "MANIFEST.sha256"
            delta = root / "MANIFEST.delta.sha256"
            old_root = module.ROOT
            module.ROOT = root
            try:
                delta.write_bytes(b"")
                base.write_bytes(b"\xff\n")
                with self.assertRaisesRegex(module.ManifestError, "unreadable.*MANIFEST.sha256"):
                    module.audit(base, delta)
                base.write_bytes(b"\n")
                with self.assertRaisesRegex(module.ManifestError, "empty.*manifest"):
                    module.audit(base, delta)
                (root / "source.txt").write_bytes(b"source\n")
                base.write_text(f"{sha(root / 'source.txt')}  source.txt\n", encoding="utf-8")
                alias = root / "alias"
                alias.symlink_to(delta)
                with self.assertRaisesRegex(module.ManifestError, "regular.*alias"):
                    module.audit(base, alias)
            finally:
                module.ROOT = old_root

    def test_website_inclusion_rules(self) -> None:
        for generated in ("node_modules", ".next", "out", ".wrangler"):
            self.assertFalse(module.included(ROOT / "website" / generated / "cache.bin"))
        for retained in ("bun.lock", "app/page.jsx", "public/films/delivery.mp4", "public/evidence/delivery.json"):
            self.assertTrue(module.included(ROOT / "website" / retained))

    def test_valid_layered_delta(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            (fixture / "b.txt").write_text("b2\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            base.write_text(
                f"{sha(fixture / 'a.txt')}  a.txt\n"
                f"{hashlib.sha256(b'b1\\n').hexdigest()}  b.txt\n",
                encoding="utf-8",
            )
            delta.write_text(f"{sha(fixture / 'b.txt')}  b.txt\n", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                report = module.audit(base, delta)
            finally:
                module.ROOT = old_root
            self.assertEqual(report["effectiveEntries"], 2)
            self.assertEqual(report["changedEntries"], 1)
            self.assertEqual(report["addedEntries"], 0)

    def test_redundant_unchanged_delta_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            digest = sha(fixture / "a.txt")
            base.write_text(f"{digest}  a.txt\n", encoding="utf-8")
            delta.write_text(f"{digest}  a.txt\n", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                self.assertIn("redundant unchanged", str(ctx.exception))
            finally:
                module.ROOT = old_root

    def test_tampered_source_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("tampered\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            base.write_text(f"{hashlib.sha256(b'a\\n').hexdigest()}  a.txt\n", encoding="utf-8")
            delta.write_text("", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                self.assertIn("digest mismatch", str(ctx.exception))
            finally:
                module.ROOT = old_root

    def test_duplicate_base_row_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            digest = sha(fixture / "a.txt")
            base.write_text(f"{digest}  a.txt\n{digest}  a.txt\n", encoding="utf-8")
            delta.write_text("", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                self.assertEqual(str(ctx.exception), "duplicate path in MANIFEST.sha256: a.txt")
            finally:
                module.ROOT = old_root

    def test_duplicate_and_redundant_delta_reports_all_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            digest = sha(fixture / "a.txt")
            base.write_text(f"{digest}  a.txt\n", encoding="utf-8")
            delta.write_text(f"{digest}  a.txt\n{digest}  a.txt\n", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                # This fixture carries two real defects: the delta duplicates a.txt, and that delta
                # digest equals the base digest (redundant). All findings are reported (fss-14iuh).
                self.assertEqual(
                    ctx.exception.findings,
                    [
                        "duplicate path in MANIFEST.delta.sha256: a.txt",
                        "redundant unchanged delta entry: a.txt",
                    ],
                )
            finally:
                module.ROOT = old_root

    def test_duplicate_added_delta_row_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            (fixture / "n.txt").write_text("new\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            base.write_text(f"{sha(fixture / 'a.txt')}  a.txt\n", encoding="utf-8")
            n_digest = sha(fixture / "n.txt")
            delta.write_text(f"{n_digest}  n.txt\n{n_digest}  n.txt\n", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                self.assertEqual(str(ctx.exception), "duplicate path in MANIFEST.delta.sha256: n.txt")
                self.assertEqual(ctx.exception.findings, ["duplicate path in MANIFEST.delta.sha256: n.txt"])
            finally:
                module.ROOT = old_root

    def test_multiple_duplicate_base_paths_and_cli_exit(self) -> None:
        # fss-14iuh: every duplicate path must be reported in one run, not just the first.
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            (fixture / "b.txt").write_text("b\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            a_digest = sha(fixture / "a.txt")
            b_digest = sha(fixture / "b.txt")
            base.write_text(
                f"{b_digest}  b.txt\n{a_digest}  a.txt\n{b_digest}  b.txt\n{a_digest}  a.txt\n{a_digest}  a.txt\n",
                encoding="utf-8",
            )
            delta.write_text("", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                with self.assertRaises(module.ManifestError) as ctx:
                    module.audit(base, delta)
                self.assertEqual(
                    ctx.exception.findings,
                    [
                        "duplicate path in MANIFEST.sha256: a.txt",
                        "duplicate path in MANIFEST.sha256: b.txt",
                    ],
                )
                self.assertEqual(
                    str(ctx.exception),
                    "duplicate path in MANIFEST.sha256: a.txt\n"
                    "duplicate path in MANIFEST.sha256: b.txt",
                )

                stdout, stderr = io.StringIO(), io.StringIO()
                old_argv = sys.argv
                sys.argv = ["manifest_audit.py", "--base", str(base), "--delta", str(delta)]
                try:
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        rc = module.main()
                finally:
                    sys.argv = old_argv
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(
                    stderr.getvalue(),
                    "layered manifest audit failed: duplicate path in MANIFEST.sha256: a.txt\n"
                    "layered manifest audit failed: duplicate path in MANIFEST.sha256: b.txt\n",
                )
            finally:
                module.ROOT = old_root

    def test_combined_base_and_delta_defects_sorted_deterministically(self) -> None:
        # fss-14iuh: all finding categories across base and delta are reported together, sorted, deterministically.
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            (fixture / "b.txt").write_text("b\n", encoding="utf-8")
            (fixture / "c.txt").write_text("tampered\n", encoding="utf-8")
            (fixture / "d.txt").write_text("unlisted\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            a_digest = sha(fixture / "a.txt")
            b_digest = sha(fixture / "b.txt")
            c_actual = sha(fixture / "c.txt")
            c_listed = hashlib.sha256(b"c\n").hexdigest()
            e_listed = hashlib.sha256(b"e\n").hexdigest()
            base.write_text(
                f"{a_digest}  a.txt\n{a_digest}  a.txt\n{c_listed}  c.txt\n{e_listed}  e.txt\n",
                encoding="utf-8",
            )
            delta.write_text(f"{a_digest}  a.txt\n{b_digest}  b.txt\n{b_digest}  b.txt\n", encoding="utf-8")
            expected_findings = [
                f"base manifest digest mismatch: c.txt: expected {c_listed}, observed {c_actual}",
                "duplicate path in MANIFEST.delta.sha256: b.txt",
                "duplicate path in MANIFEST.sha256: a.txt",
                "layered manifest lists excluded/unknown files: e.txt",
                "redundant unchanged delta entry: a.txt",
                "source files missing from layered manifest: d.txt",
            ]
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                for _ in range(2):
                    with self.assertRaises(module.ManifestError) as ctx:
                        module.audit(base, delta)
                    self.assertEqual(ctx.exception.findings, expected_findings)
                    self.assertEqual(str(ctx.exception), "\n".join(expected_findings))
            finally:
                module.ROOT = old_root

    def test_agent_mail_db_excluded_from_covered_source_set(self) -> None:
        # Agent-runtime state (.agent_mail.db) is excluded from the covered source set, so its
        # presence on disk neither creates a missing-source finding nor enters the effective root.
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            (fixture / "a.txt").write_text("a\n", encoding="utf-8")
            (fixture / ".agent_mail.db").write_text("runtime state\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            base.write_text(f"{sha(fixture / 'a.txt')}  a.txt\n", encoding="utf-8")
            delta.write_text("", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                report = module.audit(base, delta)
                self.assertEqual(report["status"], "passed")
                self.assertEqual(report["effectiveEntries"], 1)
            finally:
                module.ROOT = old_root

    def test_gitignored_local_caches_pass_while_untracked_and_1byte_flip_fail(self) -> None:
        # RC-T01 Step 1: gitignored local caches pass manifest audit cleanly, while an
        # untracked non-ignored file OR a 1-byte tracked file mutation fails closed!
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            tracked = fixture / "tracked.txt"
            tracked.write_text("canonical-bytes\n", encoding="utf-8")
            for rel in (
                ".pytest_cache/v/cache/nodeids",
                "website/.next-prod/BUILD_ID",
                "website/.ruff_cache/0.1/cache",
                "website/art/estate/assets/hdri.exr",
                "website/art/estate/build/render.tmp",
                "storage.sqlite3",
                "storage.sqlite3-wal",
                "storage.sqlite3-shm",
            ):
                p = fixture / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("transient\n", encoding="utf-8")
            base = fixture / "MANIFEST.sha256"
            delta = fixture / "MANIFEST.delta.sha256"
            base.write_text(f"{sha(tracked)}  tracked.txt\n", encoding="utf-8")
            delta.write_text("", encoding="utf-8")
            old_root = module.ROOT
            module.ROOT = fixture
            try:
                report = module.audit(base, delta)
                self.assertEqual(report["status"], "passed")
                self.assertEqual(report["effectiveEntries"], 1)

                # Inject an untracked non-ignored file -> MUST fail closed.
                stray = fixture / "stray_untracked.rs"
                stray.write_text("// rogue\n", encoding="utf-8")
                with self.assertRaises(module.ManifestError) as ctx_untracked:
                    module.audit(base, delta)
                self.assertIn("stray_untracked.rs", str(ctx_untracked.exception))
                stray.unlink()

                # Flip 1 byte in tracked file without updating MANIFEST -> MUST fail closed.
                raw = bytearray(tracked.read_bytes())
                raw[0] ^= 0x01
                tracked.write_bytes(bytes(raw))
                with self.assertRaises(module.ManifestError) as ctx_flip:
                    module.audit(base, delta)
                self.assertIn("digest mismatch", str(ctx_flip.exception))
            finally:
                module.ROOT = old_root


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestManifestAudit)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        sys.exit(1)
    print("layered manifest audit tests passed")
