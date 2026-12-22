#!/usr/bin/env python3
"""Contract & fault tests for reusable lane QL-THREAT-001 (scripts/lanes/threat.sh, fss-x4a.29.9)."""

import hashlib
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "lanes" / "threat.sh"


class TestQlThreatLane(unittest.TestCase):
    def test_passing_suite_cannot_substitute_for_holdout_error_evidence(self) -> None:
        name = "holdout_records_every_fixed_threshold_error_without_exposing_split_keys"
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "evaluation.log"
            command = [
                "python3", "-B", str(SCRIPT.with_name("verify_test_lane.py")),
                "check-log", str(log), "cargo", "test", "--test", "evaluation_cli",
                "--", "--show-output",
            ]
            for test, evidence in [
                ("unrelated", ""), (name, ""), (name, "FSS-100 {}\n"),
                (name, "FSS-100 {}\nFSS-100 {}\n"),
            ]:
                with self.subTest(test=test, evidence=evidence):
                    log.write_text(
                        "     Running tests/evaluation_cli.rs (target/debug/deps/evaluation_cli)\n"
                        f"test {test} ... ok\n{evidence}"
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
                        encoding="utf-8",
                    )
                    result = subprocess.run(command, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("[FAIL]", result.stderr)

    def test_list_covers_all_five_threat_pillars(self) -> None:
        out = subprocess.check_output(["bash", str(SCRIPT), "--list"], text=True)
        lines = [line.split("\t") for line in out.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 8)
        self.assertEqual(lines[5][2], "thr-05b-slo-alert-qualification")
        self.assertEqual(len({row[2] for row in lines}), len(lines))
        pillars = {parts[1] for parts in lines}
        self.assertEqual(
            pillars,
            {
                "calibration_and_alert_budget",
                "independence_and_failure_domains",
                "hard_negative_and_miss_ledger",
                "sensor_health_and_tamper",
                "multi_source_corroboration",
            },
        )
        for parts in lines:
            self.assertEqual(parts[0], "QL-THREAT-001")

    def test_missing_prerequisite_fails_closed_non_pass(self) -> None:
        proc = subprocess.run(
            ["bash", str(SCRIPT), "--dry-run-missing-prereq"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 5)
        self.assertIn("unavailable_prerequisite", proc.stderr)

    def test_static_lane_run_and_standalone_verifier_and_tamper_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td) / "threat-run"
            proc = subprocess.run(
                ["bash", str(SCRIPT), "--only-static", "--receipt-dir", str(run_dir)],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            receipt_path = run_dir / "threat-receipt.json"
            self.assertTrue(receipt_path.is_file())
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["laneId"], "QL-THREAT-001")
            self.assertEqual(receipt["status"], "passed")
            self.assertEqual(len(receipt["commands"]), 2)

            # Full verifier MUST refuse static-only receipt.
            refuse_partial = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path)],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertNotEqual(refuse_partial.returncode, 0)
            self.assertIn("incomplete QL-THREAT-001 receipt", refuse_partial.stderr)

            # Static-only verifier passes cleanly on unmodified bundle.
            ver = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertEqual(ver.returncode, 0, f"stderr={ver.stderr}")
            self.assertIn("[PASS] QL-THREAT-001 standalone verifier", ver.stdout)

            # Fault 1: Tampered log invalidates digest.
            log_file = run_dir / "thr-01-threat-schema-constitution.log"
            orig_bytes = log_file.read_bytes()
            log_file.write_bytes(orig_bytes + b"\ntampered")
            bad_digest = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_digest.returncode, 0)
            log_file.write_bytes(orig_bytes)

            steps_path = run_dir / "threat-steps.jsonl"
            orig_steps = steps_path.read_text(encoding="utf-8")
            orig_receipt_text = receipt_path.read_text(encoding="utf-8")
            # Matching forged argv in both files must not substitute for the actual check.
            original_rows = [json.loads(line) for line in orig_steps.splitlines()]
            for field, value in (("argv", ["true"]), ("pillar", "wrong"), ("stepId", "other")):
                with self.subTest(field=field):
                    altered = [dict(r) for r in original_rows]
                    altered[0][field] = value
                    rec = json.loads(orig_receipt_text)
                    if field == "argv":
                        rec["commands"][0][field] = value
                    steps_path.write_text("\n".join(json.dumps(r) for r in altered) + "\n")
                    receipt_path.write_text(json.dumps(rec))
                    rejected = subprocess.run(
                        ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                        capture_output=True, text=True,
                    )
                    self.assertEqual(rejected.returncode, 2, rejected.stderr)

            # Fault 2: Secret canary leak in log exits 3 even with matching digest.
            leaked_bytes = orig_bytes + b"\npassword=supersecret\n"
            log_file.write_bytes(leaked_bytes)
            leaked_digest = "sha256:" + hashlib.sha256(leaked_bytes).hexdigest()
            rows = [json.loads(line) for line in orig_steps.splitlines() if line.strip()]
            rows[0]["outputDigest"] = leaked_digest
            steps_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            rec_copy = json.loads(orig_receipt_text)
            rec_copy["commands"][0]["outputDigest"] = leaked_digest
            receipt_path.write_text(json.dumps(rec_copy), encoding="utf-8")
            secret_fail = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(secret_fail.returncode, 3)

            # Fault 3: Skipped status in receipt fails closed.
            log_file.write_bytes(orig_bytes)
            steps_path.write_text(orig_steps, encoding="utf-8")
            rec_skip = json.loads(orig_receipt_text)
            rec_skip["commands"][0]["status"] = "skipped"
            receipt_path.write_text(json.dumps(rec_skip), encoding="utf-8")
            skip_fail = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(skip_fail.returncode, 0)

            # Fault 4: Path-traversal logFile fails closed.
            outside_file = Path(td) / "outside.log"
            outside_file.write_bytes(b"outside-data\n")
            outside_digest = "sha256:" + hashlib.sha256(b"outside-data\n").hexdigest()
            trav_rows = [json.loads(line) for line in orig_steps.splitlines() if line.strip()]
            trav_rows[0]["logFile"] = "../outside.log"
            trav_rows[0]["outputDigest"] = outside_digest
            steps_path.write_text("\n".join(json.dumps(r) for r in trav_rows) + "\n", encoding="utf-8")
            rec_trav = json.loads(orig_receipt_text)
            rec_trav["commands"][0]["outputDigest"] = outside_digest
            receipt_path.write_text(json.dumps(rec_trav), encoding="utf-8")
            trav_fail = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(trav_fail.returncode, 2)
            self.assertIn("unsafe step log filename", trav_fail.stderr)

            # Fault 5: Symlink escape fails closed.
            sym_log = run_dir / "escape.log"
            sym_log.symlink_to(outside_file)
            sym_rows = [json.loads(line) for line in orig_steps.splitlines() if line.strip()]
            sym_rows[0]["logFile"] = "escape.log"
            sym_rows[0]["outputDigest"] = outside_digest
            steps_path.write_text("\n".join(json.dumps(r) for r in sym_rows) + "\n", encoding="utf-8")
            sym_fail = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(sym_fail.returncode, 2)
            self.assertIn("missing or escaped step log artifact", sym_fail.stderr)

    def test_full_eight_step_plan_mutations_cancellation_and_source_drift(self) -> None:
        """RC-60 / RC-T53: full 8-step threat contract, holdout ledger binding, every mutation, cancel, and source drift."""
        verifier = runpy.run_path(str(SCRIPT.with_name("verify_test_lane.py")))
        dump_code = (
            'set -e; ROOT="$1"; MODE="list"; '
            'eval "$(awk \'/^TOOLCHAIN=/{p=1} /^visit_steps\\(\\)/{exit} p\' "$2")"; '
            'python3 -c \'import json, sys; t=sys.argv[1:]; out=[]; '
            'i=0\nwhile i<len(t): n=int(t[i]); out.append([t[i+1],t[i+2],t[i+3:i+1+n]]); i+=n+1\n'
            'print(json.dumps(out))\' "${STEP_PLAN[@]}"'
        )
        plan = json.loads(subprocess.check_output(["bash", "-c", dump_code, "_", str(REPO), str(SCRIPT)], text=True))
        list_rows = [
            line.split("\t")
            for line in subprocess.check_output(["bash", str(SCRIPT), "--list"], text=True).splitlines()
            if line.strip()
        ]
        self.assertEqual([(r[2], r[1]) for r in list_rows], [(s, p) for s, p, _ in plan])
        self.assertEqual(len(plan), 8)

        def build_fss100_holdout_line() -> str:
            manifest_d = "sha256:" + hashlib.sha256(b"fss100-manifest").hexdigest()
            point_d = "sha256:" + hashlib.sha256(b"fss100-point").hexdigest()
            report_d = "sha256:" + hashlib.sha256(b"fss100-report").hexdigest()
            expected = {
                "unmatched_event_ids": ["missed", "vehicle"],
                "below_threshold_event_ids": ["person-b"],
                "false_alert_candidate_ids": ["orphan", "person-fp", "wrong-class"],
                "not_observable_event_ids": ["hidden"],
            }
            def enc_text(v: str) -> bytes:
                b = v.encode("utf-8")
                return len(b).to_bytes(8, "big") + b
            buf = bytearray(enc_text("fss.evaluation.holdout_errors.v1"))
            for d in (manifest_d, point_d):
                buf.extend(b"\x01" + bytes.fromhex(d[7:]))
            for ids in expected.values():
                buf.extend(len(ids).to_bytes(8, "big"))
                for item in ids:
                    buf.extend(enc_text(item))
            ledger_d = "sha256:" + hashlib.sha256(buf).hexdigest()
            payload = {
                "report_digest": report_d,
                "holdout": {"fixed_threshold_ppm": 800000, "manifest_digest": manifest_d, "report_digest": report_d},
                "fixed_operating_point": {
                    "threshold_ppm": 800000, "digest": point_d, "report_digest": report_d,
                    "true_positives": 1, "false_negatives": 3, "false_positives": 3,
                },
                "counts_full_matching": {"not_observable_truth_events": 1},
                "holdout_error_ledger": {
                    "schema": "fss.evaluation.holdout_errors.v1",
                    "threshold_ppm": 800000,
                    "manifest_digest": manifest_d,
                    "fixed_point_digest": point_d,
                    "digest": ledger_d,
                    **expected,
                },
            }
            return "FSS-100 " + json.dumps(payload, separators=(",", ":")) + "\n"

        def build_valid_log(argv: list[str]) -> bytes:
            if argv[0] == "python3":
                return f"{verifier['STATIC'][argv[1]]}\n".encode("utf-8")
            targets = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--test"]
            targets.extend(["lib"] * argv.count("--lib"))
            chunks = []
            for t in targets:
                hdr = "unittests src/lib.rs" if t == "lib" else f"tests/{t}.rs"
                if t == "evaluation_cli":
                    chunks.append(
                        f"     Running {hdr} (target/debug/deps/{t}-abc)\n"
                        "running 1 test\n"
                        "test holdout_records_every_fixed_threshold_error_without_exposing_split_keys ... ok\n"
                        + build_fss100_holdout_line()
                        + "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                    )
                else:
                    chunks.append(
                        f"     Running {hdr} (target/debug/deps/{t}-abc)\n"
                        f"running 1 test\ntest {t}_contract_check ... ok\n"
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                    )
            return "".join(chunks).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            clean_repo = Path(td) / "clean-repo"
            for rel in (
                "Cargo.lock",
                "rust-toolchain.toml",
                "architecture/franken_imports.json",
                "architecture/dependency_allowlist.toml",
                "scripts/sibling_closure.py",
                "scripts/manifest_audit.py",
                "scripts/lanes/verify_test_lane.py",
                "scripts/lanes/threat.sh",
            ):
                dst = clean_repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO / rel, dst)
            manifest_lines = []
            for p in sorted(clean_repo.rglob("*")):
                if p.is_file():
                    rel_s = p.relative_to(clean_repo).as_posix()
                    manifest_lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {rel_s}\n")
            (clean_repo / "MANIFEST.sha256").write_text("".join(manifest_lines), encoding="utf-8")
            (clean_repo / "MANIFEST.delta.sha256").write_text("", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=clean_repo, check=True)
            subprocess.run(["git", "config", "user.email", "test@fss.local"], cwd=clean_repo, check=True)
            subprocess.run(["git", "config", "user.name", "FSS Test"], cwd=clean_repo, check=True)
            subprocess.run(["git", "add", "."], cwd=clean_repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "rc-t53 threat fixture"], cwd=clean_repo, check=True)

            clean_script = clean_repo / "scripts" / "lanes" / "threat.sh"
            head_commit = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=clean_repo, text=True).strip()
            head_tree = "git-tree:" + subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=clean_repo, text=True).strip()
            sibling = subprocess.check_output(["python3", "scripts/sibling_closure.py", str(clean_repo)], cwd=clean_repo, text=True).strip()
            manifest_out = subprocess.check_output(["python3", "scripts/manifest_audit.py"], cwd=clean_repo, text=True)
            manifest_root = next(line.split("=", 1)[1] for line in manifest_out.splitlines() if line.startswith("effectiveRoot="))
            lock_digest = "sha256:" + hashlib.sha256((clean_repo / "Cargo.lock").read_bytes()).hexdigest()
            toolchain = next(
                line.split('"')[1]
                for line in (clean_repo / "rust-toolchain.toml").read_text(encoding="utf-8").splitlines()
                if line.strip().startswith("channel")
            )

            run_dir = Path(td) / "full-threat"
            run_dir.mkdir()
            base_steps = []
            base_cmds = []
            base_logs: dict[str, bytes] = {}
            for step_id, pillar, argv in plan:
                data = build_valid_log(argv)
                base_logs[step_id] = data
                (run_dir / f"{step_id}.log").write_bytes(data)
                dig = "sha256:" + hashlib.sha256(data).hexdigest()
                base_steps.append({
                    "laneId": "QL-THREAT-001",
                    "stepId": step_id,
                    "pillar": pillar,
                    "status": "passed",
                    "outputDigest": dig,
                    "logFile": f"{step_id}.log",
                    "durationMs": 5,
                    "argv": argv,
                    "guidance": "none",
                })
                base_cmds.append({"id": step_id, "status": "passed", "outputDigest": dig, "argv": argv})

            base_receipt = {
                "schema": "fss.release_qualification_receipt.v1",
                "laneId": "QL-THREAT-001",
                "status": "passed",
                "cargoLockDigest": lock_digest,
                "toolchain": toolchain,
                "sourceCommit": head_commit,
                "sourceTree": head_tree,
                "siblingClosureDigest": sibling,
                "artifactManifestDigest": manifest_root,
                "commands": base_cmds,
            }

            def write_bundle(steps_rows, cmds_rows, receipt_obj):
                (run_dir / "threat-steps.jsonl").write_text(
                    "\n".join(json.dumps(r, separators=(",", ":")) for r in steps_rows) + "\n",
                    encoding="utf-8",
                )
                (run_dir / "commands.jsonl").write_text(
                    "\n".join(json.dumps(r, separators=(",", ":")) for r in cmds_rows) + "\n",
                    encoding="utf-8",
                )
                (run_dir / "threat-receipt.json").write_text(json.dumps(dict(receipt_obj, commands=cmds_rows)), encoding="utf-8")

            write_bundle(base_steps, base_cmds, base_receipt)
            receipt_path = run_dir / "threat-receipt.json"

            # Baseline full 8-step verification passes deterministically and emits resource bounds!
            ver = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertIn("[PASS] QL-THREAT-001 standalone verifier (full-5-pillar): 8 steps", ver.stdout)
            self.assertIn("[resource-bounds] lane=QL-THREAT-001 steps=8", ver.stdout)

            # Remove each step (including thr-05b-slo-alert-qualification) -> MUST fail closed!
            for idx in range(len(plan)):
                with self.subTest(remove_step=plan[idx][0]):
                    write_bundle(base_steps[:idx] + base_steps[idx + 1:], base_cmds[:idx] + base_cmds[idx + 1:], base_receipt)
                    self.assertEqual(
                        subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                        2,
                    )

            # Duplicate, swap, mid-stage cancel, and source drift -> ALL fail closed!
            write_bundle(base_steps + [base_steps[0]], base_cmds + [base_cmds[0]], base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            swapped_s, swapped_c = list(base_steps), list(base_cmds)
            swapped_s[4], swapped_s[5] = swapped_s[5], swapped_s[4]
            swapped_c[4], swapped_c[5] = swapped_c[5], swapped_c[4]
            write_bundle(swapped_s, swapped_c, base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            write_bundle(base_steps[:4], base_cmds[:4], base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            write_bundle(base_steps, base_cmds, dict(base_receipt, sourceTree="git-tree:" + "0" * 40))
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )


if __name__ == "__main__":
    unittest.main()
