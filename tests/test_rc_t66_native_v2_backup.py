#!/usr/bin/env python3
"""RC-T66 and RC-T102 process checks for local deployment backup and restore.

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
import time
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
        with isolated_bin.open("rb") as binary:
            cls.binary_digest = "sha256:" + hashlib.file_digest(binary, "sha256").hexdigest()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._bin_tmp.cleanup()

    def setUp(self) -> None:
        self.started = time.monotonic_ns()
        self.results: list[tuple[int, int]] = []

    def tearDown(self) -> None:
        print(json.dumps({
            "case": self._testMethodName,
            "fss_digest": self.binary_digest,
            "elapsed_ms": (time.monotonic_ns() - self.started) // 1_000_000,
            "process_count": len(self.results),
            "exit_codes": [code for code, _ in self.results],
            "output_bytes": sum(size for _, size in self.results),
        }, sort_keys=True))

    def run_fss(self, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [str(self.fss), *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.results.append((result.returncode, len(result.stdout.encode()) + len(result.stderr.encode())))
        return result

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
            for invalid in (["--bundle"], ["--bundle="], ["--bundle", "one", "--bundle=two"]):
                with self.subTest(invalid=invalid):
                    rejected = self.run_fss(
                        "backup", "plan", "--root", str(site), "--allow-originals", "--json",
                        *invalid, cwd=work,
                    )
                    self.assertEqual(rejected.returncode, 2)
                    self.assertFalse((work / "one").exists() or (work / "two").exists())
                    self.assertEqual(snapshot_tree(site), frozen_before)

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

    def test_03_recorded_incident_and_historical_session_follow_the_proposed_command(self) -> None:
        """RC-T102. Keep the expected incident and absence limit independent of the copy."""
        movie = REPO_ROOT / "website/public/watch/night-digest/after-hours.mp4"
        movie_digest = "sha256:46d6ff6b1c9459e062722f975d80d69515cd35ee8f0dffe4a32ea5129372587d"
        event_digest = "sha256:7cde2492f39df6fdc10f5dfade7146d6a564fa11ce146be051f88be0982cd281"
        self.assertEqual("sha256:" + hashlib.sha256(movie.read_bytes()).hexdigest(), movie_digest)
        recorded = json.loads(movie.with_name("after-hours-watch.json").read_bytes())
        original = recorded["candidates"][0]
        proposal = "sha256:b93a47c66895ac1ba56161bcbc87ac7004c7ccb5d7d653a474908020cda5c900"
        self.assertEqual(original["proposal_digest"], proposal)
        self.assertEqual((recorded["frames_decoded"], recorded["candidate_count"]), (64, 3))
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)

            def invoke(*args: str) -> dict:
                proc = self.run_fss(*args, cwd=work)
                self.assertEqual(proc.returncode, 0, (args[:2], proc.stderr[:300], proc.stdout[:300]))
                return json.loads(proc.stdout)

            def verify_incident(root: str) -> None:
                events = invoke("query", "--root", root, "--target", "events", "--json")
                handles = [h for h in events["payload"]["evidenceHandles"] if h["kind"] == "event_manifest"]
                self.assertEqual([h["objectDigest"] for h in handles], [event_digest])
                self.assertEqual(handles[0]["availability"], "available")
                self.assertEqual(handles[0]["privacyClass"], "private:property")
                self.assertEqual(handles[0]["requiredCapability"], "CAP-AGENT-QUERY-001")
                self.assertEqual(handles[0]["allowedHydration"], ["H0"])
                explanation = invoke(
                    "explain", "--root", root, "--event-id", original["event_id"], "--json",
                )
                self.assertEqual((explanation["operationId"], explanation["outcome"]), ("AOP-011", "ok"))
                detail = explanation["payload"]
                self.assertEqual(detail["answerClass"], "indeterminate")
                self.assertEqual([item["objectDigest"] for item in detail["evidenceHandles"]
                                  if item["kind"] == "event_manifest"], [event_digest])
                self.assertIn("site activity outside the retained recording",
                              detail["coverage"]["notObservableDomain"])
                brief = invoke("orient", "--view", "brief", "--root", root, "--json")
                coverage = brief["payload"]["situationFrame"]["coverage"]
                self.assertFalse(coverage["absenceClaimsCertified"])
                self.assertEqual(coverage["gaps"], ["No CoverageWitness is retained for the site."])

            site = ["--root", "recorded", "--site", "site:juniper-house"]
            imported = invoke(
                "media", "import", *site, "--input", str(movie), "--sensor", "sensor:porch",
                "--stream", "stream:after-hours", "--media-format", "mp4avc",
                "--receive-time-ns", "110000000000", "--capture-start-ns", "100000000000",
                "--capture-uncertainty-ns", "1000000", "--assumed-fps", "8", "--json",
            )
            self.assertEqual(imported["input_sha256"], movie_digest)
            watch = [
                "event", "watch", *site, "--import-id", imported["import_identity"],
                "--interpretation", "ycbcr", "--zone", "porch:0,0,640,360",
                "--pixel-threshold", "12", "--threshold-sigma", "2", "--min-region-pixels", "100",
                "--confirmation-hits", "2", "--first-segment", "0", "--segment-count", "64", "--json",
            ]
            preview = invoke(*watch)
            self.assertEqual(preview["candidates"][0]["proposal_digest"], proposal)
            published = invoke(*watch, "--approve", proposal)
            retried = invoke(*watch, "--approve", proposal)
            self.assertEqual([r["published_count"] for r in (preview, published, retried)], [0, 1, 0])
            self.assertEqual(retried["already_published_count"], 1)
            self.assertEqual(retried["authority_sequence"], published["authority_sequence"])
            for report in (recorded, preview, published, retried):
                for key in ("import_identity", "import_root", "analysis_digest", "frames_decoded", "candidate_count"):
                    self.assertEqual(report[key], recorded[key], key)
                for key in ("event_id", "proposal_digest", "provenance_root"):
                    self.assertEqual(report["candidates"][0][key], original[key], key)
                for key in ("effects_authorized", "alert_authorized", "absence_certifiable", "corroborated"):
                    self.assertIs(report[key], False, key)
            fusion = invoke(
                "fuse", "evaluate", "--root", "recorded", "--event-id", original["event_id"], "--json",
            )
            self.assertEqual((fusion["operationId"], fusion["outcome"]), ("AOP-005", "ok"))
            self.assertIs(fusion["payload"]["effectsAuthorized"], False)
            baseline = fusion["payload"]["baseline"]
            self.assertEqual(baseline["supportingClusters"], 0)
            self.assertEqual(baseline["knowledgeState"], "unknown")
            self.assertIn("uncalibrated_evidence_ignored", baseline["reasons"])
            verify_incident("recorded")

            def transfer(source: str, destination: str, profile: str, historical: bool) -> None:
                bundle = destination + " bundle"
                before = snapshot_tree(work / source)
                flags = ["--root", source, "--bundle", bundle, "--allow-originals", "--json"]
                plan = invoke("backup", "plan", *flags)
                self.assertEqual(plan["profile"], profile)
                self.assertEqual(plan["status"], "planned")
                self.assertFalse((work / bundle).exists())
                self.assertEqual(snapshot_tree(work / source), before)
                pin = plan["manifest_digest"]
                self.assertEqual(plan["approval_digest"], pin)
                argv = shlex.split(plan["approve_command"])
                self.assertEqual(argv, ["fss", "backup", "create", *flags, "--approve", pin])
                created = invoke(*argv[1:])
                self.assertEqual(snapshot_tree(work / source), before)
                read = ["--bundle", bundle, "--allow-originals", "--approve", pin, "--json"]
                inspected = invoke("backup", "inspect", *read)
                restored = invoke("backup", "restore", *read, "--root", destination)
                for doc, status in ((created, "created"), (inspected, "verified"), (restored, "restored")):
                    self.assertEqual(doc["status"], status)
                    self.assertEqual(doc["manifest_digest"], pin)
                    self.assertEqual(doc["profile"], profile)
                    self.assertEqual(doc["source_anchor"], plan["source_anchor"])
                    self.assertEqual(doc["excluded_roots"], ["external_archives", "secret_stores"])
                fence = restored["restoration"]
                self.assertTrue(fence["alert_effects_disabled"])
                self.assertFalse(fence["effect_reconciliation_performed"])
                self.assertEqual(fence["agent_mutations_disabled"], historical)
                self.assertEqual(
                    fence["destination_anchor"]["capsuleSequence"], plan["source_anchor"]["capsuleSequence"] + 1
                )
                if historical:
                    self.assertEqual(restored["agent_state"]["session_count"], 1)
                verify_incident(destination)
                print(json.dumps({
                    "profile": profile, "fixture": movie_digest, "event": event_digest,
                    "manifest": pin, "files": plan["file_count"], "status": restored["status"],
                    "fence": fence["destination_anchor"]["capsuleSequence"],
                }, sort_keys=True))

            transfer("recorded", "cold", "reference-core-local-v1", False)
            session = invoke(
                "session", "open", "--root", "cold", "--mission-text", "Review the porch event",
                "--objective", "Account for the missing coverage", "--budget-tokens", "10000", "--json",
            )
            handoff = invoke("handoff", "--root", "cold", "--session", session["sessionId"], "--json")
            transfer("cold", "history", "reference-local-with-agent-v1", True)
            resume = ["session", "resume", "--handoff", handoff["payload"]["handoffId"], "--json"]
            self.assertEqual(invoke(*resume, "--root", "cold")["outcome"], "ok")
            denied = self.run_fss(*resume, "--root", "history", cwd=work)
            self.assertEqual(denied.returncode, 5)
            self.assertEqual(json.loads(denied.stdout)["errorId"], "ERR-AGENT-SESSION-STORE-INVALID-001")


if __name__ == "__main__":
    unittest.main()
