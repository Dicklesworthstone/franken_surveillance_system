#!/usr/bin/env python3
"""RC-T66 independent process-level verifier for native v2 local deployment backup & restore.

Freezes pre-backup expectations outside FSS, exercises the real compiled `fss` binary
(`fss quickstart`, `fss backup plan/create/inspect/restore`, `fss status`, `fss orient`),
verifies secret exclusion (`vault/`), derived-store rebuild (`objects/index`, `projections/mvcc`),
irreversible restore fence advancement, negative tampered-bundle / missing-layout / missing-grant
refusals, and self-tests the verifier against altered outputs.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_fss_binary() -> Path:
    env_bin = os.environ.get("FSS_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    for candidate in (
        Path("/data/cargo-targets/debug/fss"),
        REPO_ROOT / "target/debug/fss",
        Path("/data/cargo-targets/release/fss"),
        REPO_ROOT / "target/release/fss",
    ):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError("compiled `fss` binary not found; set FSS_BIN or build --bin fss")


def snapshot_tree(root: Path) -> dict[str, str]:
    inv: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_dir():
            inv[rel + "/"] = "DIR"
        elif p.is_file():
            inv[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return inv


def contains_bytes(root: Path, needle: bytes) -> bool:
    for p in root.rglob("*"):
        if p.is_file() and needle in p.read_bytes():
            return True
    return False


def verify_backup_report(report: dict, expected_status: str, expected_profile: str) -> None:
    if report.get("format") != "fss.deployment_backup_report.v1":
        raise AssertionError(f"unexpected format: {report.get('format')}")
    if report.get("status") != expected_status:
        raise AssertionError(f"expected status={expected_status}, got {report.get('status')}")
    if report.get("profile") != expected_profile:
        raise AssertionError(f"expected profile={expected_profile}, got {report.get('profile')}")
    digest = report.get("manifest_digest", "")
    if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
        raise AssertionError(f"invalid manifest_digest: {digest!r}")
    excluded = report.get("excluded_roots", [])
    if "vault" not in excluded:
        raise AssertionError(f"vault must be explicitly declared in excluded_roots: {excluded}")
    rebuilt = report.get("rebuilt_derived_roots", [])
    if "projections/mvcc" not in rebuilt or "objects/index" not in rebuilt:
        raise AssertionError(f"derived stores missing from rebuilt_derived_roots: {rebuilt}")


class RcT66NativeV2BackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        src_fss = find_fss_binary()
        # Isolate the single compiled `fss` executable into a clean temporary bin directory
        # so stale companion binaries in a shared cargo target dir cannot intercept multicall
        # dispatch and to match an isolated host-namespace installation.
        cls._bin_tmp = tempfile.TemporaryDirectory()
        isolated_bin = Path(cls._bin_tmp.name) / "fss"
        shutil.copy2(src_fss, isolated_bin)
        cls.fss = isolated_bin

    @classmethod
    def tearDownClass(cls) -> None:
        cls._bin_tmp.cleanup()

    def run_fss(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.fss), *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_01_quickstart_v2_roundtrip_status_orient_and_vault_exclusion(self) -> None:
        canary = b"VAULT-SECRET-CANARY-RC-T66-DO-NOT-COPY"
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            site = work / "camera site"
            bundle = work / "Jo's backup"
            restored = work / "restored"

            qs = self.run_fss(
                "quickstart",
                "rtsp://127.0.0.1:8554/cam1",
                "--root",
                str(site),
                "--json",
                cwd=work,
            )
            self.assertEqual(qs.returncode, 0, f"quickstart failed: {qs.stdout}\n{qs.stderr}")

            # Plant a secret vault directory with a canary secret that must never be copied.
            vault_dir = site / "vault"
            vault_dir.mkdir(mode=0o700)
            (vault_dir / "vault.fssv").write_bytes(canary)

            # Freeze pre-backup source inventory outside FSS.
            frozen_before = snapshot_tree(site)
            self.assertIn("LAYOUT", frozen_before)
            self.assertIn("site.json", frozen_before)
            self.assertIn("ledger/epochs/0000000000000000.fssj", frozen_before)

            # 1. Plan
            plan_proc = self.run_fss(
                "backup", "plan", "--root", str(site), "--allow-originals", "--json", cwd=work
            )
            self.assertEqual(plan_proc.returncode, 0, f"plan failed: {plan_proc.stdout}\n{plan_proc.stderr}")
            self.assertNotIn(canary.decode(), plan_proc.stdout)
            plan = json.loads(plan_proc.stdout)
            verify_backup_report(plan, "planned", "reference-native-v2")
            self.assertIn("site.json", plan["supported_roots"])
            self.assertTrue(
                any("local_vault_excluded" in r for r in plan["key_recovery_requirements"]),
                f"expected vault key recovery requirement: {plan['key_recovery_requirements']}",
            )
            self.assertEqual(snapshot_tree(site), frozen_before, "plan mutated source site")

            pin = plan["manifest_digest"]
            self.assertEqual(plan["approval_digest"], pin)
            self.assertIsNone(plan["approve_command"])
            self.assertEqual(plan["approval_requires"], ["--bundle"])

            # RC-T102. A plan can propose a destination without creating or opening it.
            proposed = self.run_fss(
                "backup", "plan", "--root", str(site), f"--bundle={bundle}",
                "--allow-originals", "--json", cwd=work,
            )
            self.assertEqual(proposed.returncode, 0, proposed.stderr)
            proposal = json.loads(proposed.stdout)
            self.assertEqual(proposal["manifest_digest"], pin)
            self.assertEqual(proposal["approval_digest"], pin)
            self.assertNotIn("approval_requires", proposal)
            self.assertFalse(bundle.exists())
            self.assertEqual(snapshot_tree(site), frozen_before)
            argv = shlex.split(proposal["approve_command"])
            self.assertEqual(argv, [
                "fss", "backup", "create", "--root", str(site), "--bundle", str(bundle),
                "--allow-originals", "--json", "--approve", pin,
            ])
            stale = pin[:-1] + ("1" if pin[-1] != "1" else "2")
            refused = self.run_fss(*argv[1:-1], stale, cwd=work)
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(json.loads(refused.stdout)["error_id"], "ERR-BACKUP-PIN-001")
            self.assertFalse(bundle.exists())
            self.assertEqual(snapshot_tree(site), frozen_before)

            # 2. Run the proposed command verbatim using the isolated binary, without a shell.
            create_proc = self.run_fss(*argv[1:], cwd=work)
            self.assertEqual(create_proc.returncode, 0, f"create failed: {create_proc.stdout}\n{create_proc.stderr}")
            created = json.loads(create_proc.stdout)
            verify_backup_report(created, "created", "reference-native-v2")
            self.assertEqual(created["manifest_digest"], pin)
            self.assertTrue((bundle / "MANIFEST").is_file())
            self.assertTrue((bundle / "payload" / "RESTORE_INCOMPLETE").is_file())
            self.assertFalse((bundle / "payload" / "vault").exists())
            self.assertFalse(contains_bytes(bundle, canary), "secret canary leaked into bundle")
            self.assertEqual(snapshot_tree(site), frozen_before, "create mutated source site")
            prior_bundle = snapshot_tree(bundle)
            self.assertNotEqual(self.run_fss(*argv[1:], cwd=work).returncode, 0)
            self.assertEqual(snapshot_tree(bundle), prior_bundle)

            # 3. Inspect bundle
            inspect_proc = self.run_fss(
                "backup",
                "inspect",
                "--bundle",
                str(bundle),
                "--expect",
                pin,
                "--allow-originals",
                "--json",
                cwd=work,
            )
            self.assertEqual(inspect_proc.returncode, 0, f"inspect failed: {inspect_proc.stdout}\n{inspect_proc.stderr}")
            inspected = json.loads(inspect_proc.stdout)
            verify_backup_report(inspected, "verified", "reference-native-v2")
            self.assertEqual(inspected["manifest_digest"], pin)

            # 4. Restore into fresh empty directory
            restore_proc = self.run_fss(
                "backup",
                "restore",
                "--bundle",
                str(bundle),
                "--root",
                str(restored),
                "--expect",
                pin,
                "--allow-originals",
                "--json",
                cwd=work,
            )
            self.assertEqual(restore_proc.returncode, 0, f"restore failed: {restore_proc.stdout}\n{restore_proc.stderr}")
            rest = json.loads(restore_proc.stdout)
            verify_backup_report(rest, "restored", "reference-native-v2")
            self.assertTrue(rest["restoration"]["alert_effects_disabled"])
            self.assertFalse(rest["restoration"]["effect_reconciliation_performed"])
            self.assertEqual(
                rest["restoration"]["destination_anchor"]["capsuleSequence"],
                plan["source_anchor"]["capsuleSequence"] + 1,
            )
            self.assertTrue((restored / "LAYOUT").is_file())
            self.assertFalse((restored / "RESTORE_INCOMPLETE").exists())
            self.assertTrue((restored / "objects" / "index" / "pack-index.fssi").is_file())
            self.assertTrue((restored / "projections" / "mvcc" / "mvcc.snap").is_file())
            self.assertFalse(contains_bytes(restored, canary))

            # 5. Live `fss status` and `fss orient` work cleanly on the restored v2 site!
            status_proc = self.run_fss("status", "--root", str(restored), "--json", cwd=work)
            self.assertEqual(status_proc.returncode, 0, f"status on restored failed: {status_proc.stdout}\n{status_proc.stderr}")
            status_doc = json.loads(status_proc.stdout)
            self.assertEqual(status_doc["doctor_verdict"], "healthy")
            self.assertEqual(status_doc["anchor"]["site_lineage"], plan["site"])
            self.assertEqual(
                status_doc["anchor"]["commit_sequence"],
                rest["restoration"]["destination_anchor"]["capsuleSequence"],
            )
            self.assertTrue(
                any(
                    row.get("evidence_family") == "deployment_restore_fence"
                    and row.get("committed_deltas", 0) >= 1
                    for row in status_doc.get("other_committed_families", [])
                ),
                f"expected deployment_restore_fence in status: {status_doc.get('other_committed_families')}",
            )

            orient_proc = self.run_fss("orient", "--root", str(restored), "--json", cwd=work)
            self.assertEqual(orient_proc.returncode, 0, f"orient on restored failed: {orient_proc.stdout}\n{orient_proc.stderr}")
            orient_doc = json.loads(orient_proc.stdout)
            self.assertEqual(orient_doc.get("outcome"), "ok", f"unexpected orient envelope: {list(orient_doc.keys())}")
            self.assertEqual(
                orient_doc["inputAnchor"]["capsuleSequence"],
                rest["restoration"]["destination_anchor"]["capsuleSequence"],
            )

    def test_02_negative_controls_missing_layout_tampered_bundle_and_verifier_self_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            empty_dir = work / "empty"
            empty_dir.mkdir()

            # Missing LAYOUT refuses with ERR-BACKUP-PROFILE-001 (never ERR-BACKUP-IO-001).
            missing = self.run_fss(
                "backup", "plan", "--root", str(empty_dir), "--allow-originals", "--json", cwd=work
            )
            self.assertEqual(missing.returncode, 1)
            missing_doc = json.loads(missing.stdout)
            self.assertEqual(missing_doc["status"], "refused")
            self.assertEqual(missing_doc["error_id"], "ERR-BACKUP-PROFILE-001")

            # Missing --allow-originals fails closed with exit 2.
            no_grant = self.run_fss("backup", "plan", "--root", str(empty_dir), "--json", cwd=work)
            self.assertEqual(no_grant.returncode, 2)
            no_grant_doc = json.loads(no_grant.stdout)
            self.assertEqual(no_grant_doc["error_id"], "ERR-CLI-MALFORMED-VALUE-001")

            # Build a real v2 bundle, then tamper in two separate copies (deleted child + replaced child).
            site = work / "site"
            bundle = work / "bundle"
            qs = self.run_fss(
                "quickstart", "rtsp://127.0.0.1:8554/cam1", "--root", str(site), "--json", cwd=work
            )
            self.assertEqual(qs.returncode, 0)
            before = snapshot_tree(site)
            for bad in (
                ["--bundle"], ["--bundle="], ["--bundle", str(bundle), "--bundle", "second"]
            ):
                refusal = self.run_fss(
                    "backup", "plan", "--root", str(site), "--allow-originals",
                    "--json", *bad, cwd=work,
                )
                self.assertEqual(refusal.returncode, 2, bad)
                self.assertFalse(bundle.exists())
                self.assertEqual(snapshot_tree(site), before)
            plan = json.loads(
                self.run_fss("backup", "plan", "--root", str(site), "--allow-originals", "--json", cwd=work).stdout
            )
            pin = plan["manifest_digest"]
            self.assertEqual(
                self.run_fss(
                    "backup", "create", "--root", str(site), "--bundle", str(bundle),
                    "--expect", pin, "--allow-originals", "--json", cwd=work,
                ).returncode,
                0,
            )

            # Copy A: delete required child effects/journal.fssj
            bundle_del = work / "bundle_del"
            shutil.copytree(bundle, bundle_del)
            (bundle_del / "payload" / "effects" / "journal.fssj").rename(work / "moved_journal")
            dest_del = work / "dest_del"
            res_del = self.run_fss(
                "backup", "restore", "--bundle", str(bundle_del), "--root", str(dest_del),
                "--expect", pin, "--allow-originals", "--json", cwd=work,
            )
            self.assertEqual(res_del.returncode, 1)
            self.assertEqual(json.loads(res_del.stdout)["status"], "refused")
            self.assertFalse(dest_del.exists())

            # Copy B: replace site.json with foreign valid JSON
            bundle_rep = work / "bundle_rep"
            shutil.copytree(bundle, bundle_rep)
            (bundle_rep / "payload" / "site.json").write_text(
                '{"schema":"fss.site_manifest.v2","site_id":"site:home","foreign":true}\n'
            )
            dest_rep = work / "dest_rep"
            res_rep = self.run_fss(
                "backup", "restore", "--bundle", str(bundle_rep), "--root", str(dest_rep),
                "--expect", pin, "--allow-originals", "--json", cwd=work,
            )
            self.assertEqual(res_rep.returncode, 1)
            self.assertEqual(json.loads(res_rep.stdout)["error_id"], "ERR-BACKUP-PIN-001")
            self.assertFalse(dest_rep.exists())

            # Verifier self-check against altered outputs (must reject forged fields).
            altered = dict(plan)
            altered["excluded_roots"] = ["projections/mvcc"]
            with self.assertRaises(AssertionError):
                verify_backup_report(altered, "planned", "reference-native-v2")
            altered2 = dict(plan)
            altered2["profile"] = "reference-core-local-v1"
            with self.assertRaises(AssertionError):
                verify_backup_report(altered2, "planned", "reference-native-v2")


if __name__ == "__main__":
    unittest.main()
