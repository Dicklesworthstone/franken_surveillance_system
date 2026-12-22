#!/usr/bin/env python3
"""Contract & fault tests for reusable lane QL-AGENT-001 (scripts/lanes/agent.sh, fss-x4a.29.10)."""

import hashlib
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "lanes" / "agent.sh"


class TestQlAgentLane(unittest.TestCase):
    def test_shared_verifier_requires_distinct_executed_tests_per_target(self) -> None:
        verifier = SCRIPT.with_name("verify_test_lane.py")
        argv = ["cargo", "test", "--lib", "--test", "contract"]
        harness = (
            b"     Running tests/contract.rs (target/debug/deps/contract-abc)\n"
            b"running 2 tests\ntest check_one ... ok\ntest check_two ... ok\n"
            b"test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
        lib = harness.replace(b"tests/contract.rs", b"unittests src/lib.rs")
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "cargo.log"
            command = ["python3", "-B", str(verifier), "check-log", str(log), *argv]
            log.write_bytes(lib + harness)
            subprocess.run(command, check=True)
            for altered in (
                b"", lib, harness + harness,
                harness.replace(b"contract.rs", b"other.rs"),
                harness.replace(b"check_two", b"check_one"),
                harness.replace(b"2 passed", b"0 passed"),
                harness.replace(b"0 filtered", b"1 filtered"),
                harness.replace(b"0 failed", b"1 failed"),
                harness.replace(b"test check_one ... ok", b""),
            ):
                log.write_bytes(lib + altered)
                self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)

    def test_list_covers_all_five_agent_pillars(self) -> None:
        out = subprocess.check_output(["bash", str(SCRIPT), "--list"], text=True)
        lines = [line.split("\t") for line in out.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 10)
        self.assertEqual(lines[3][2], "agt-03b-slo-core-qualification")
        self.assertEqual(lines[6][1:], ["contingent_planning_and_effects", "agt-05b-test-agent-case-001"])
        self.assertEqual(len({row[2] for row in lines}), len(lines))
        pillars = {parts[1] for parts in lines}
        self.assertEqual(
            pillars,
            {
                "cognitive_facet_and_schemas",
                "epistemic_and_world_envelope",
                "orientation_and_context",
                "contingent_planning_and_effects",
                "handoff_and_accretion",
            },
        )
        for parts in lines:
            self.assertEqual(parts[0], "QL-AGENT-001")

    def test_case_diagnostic_modes_cannot_replace_a_full_verification(self) -> None:
        for args in (
            ["--only-static", "--only-case"], ["--only-case", "--verify-case-log", "log"],
            ["--verify-receipt", "receipt", "--verify-case-log", "log"],
            ["--verify-case-log", "log", "--verify-receipt", "receipt"],
        ):
            proc = subprocess.run(["bash", str(SCRIPT), *args], capture_output=True)
            self.assertEqual(proc.returncode, 4, args)

    def test_case_verifier_rejects_partial_or_divergent_proof_even_with_green_counts(self) -> None:
        verifier = runpy.run_path(str(SCRIPT.with_name("verify_test_lane.py")))
        prefix = verifier["CASE_PREFIX"]
        outcomes = verifier["case_oracle"]()
        self.assertEqual(outcomes["independent"]["riskMicro"], 165_000)
        self.assertEqual(outcomes["independent"]["evoiMicro"], 22_150)
        self.assertEqual(len(outcomes), 7)
        markers = [prefix + json.dumps(row) + "\n" for row in outcomes.values()]
        frames = []
        for target, names in verifier["CASE_ASSERTIONS"].items():
            header = f"     Running tests/{target}.rs (target/debug/deps/{target}-abc)\n"
            n = len(names)
            body = f"running {n} tests\n" + "".join(f"test {name} ... ok\n" for name in sorted(names))
            if target == verifier["SCHEDULER"]:
                body += "".join(reversed(markers))
            body += f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
            # A remote harness can deliver the Cargo header after the result.
            content = body + header if not frames else header + body
            frames.append(prefix + "BEGIN\n" + content + prefix + "END\n")
        valid = "".join(frames)
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "case.log"
            command = ["bash", str(SCRIPT), "--verify-case-log", str(log)]
            log.write_text(valid)
            subprocess.run(command, check=True)
            faults = {
                "missing suite": valid.replace(frames[-1], ""),
                "wrong scope": frames[1] + frames[0] + "".join(frames[2:]),
                "truncated frame": valid.replace(prefix + "END\n", "", 1),
                "unrelated assertion": valid.replace("case_discriminator_requires", "other", 1),
                "extra failure": valid.replace("test result:", "test bad ... FAILED\ntest result:", 1),
                "ignored": valid.replace("0 ignored", "1 ignored", 1),
                "filtered": valid.replace("0 filtered", "1 filtered", 1),
                "missing outcome": valid.replace(markers[0], ""),
                "duplicate outcome": valid.replace(markers[0], markers[0] * 2),
                "malformed": valid.replace(markers[0], prefix + "{\n"),
                "duplicate field": valid.replace('{"version":', '{"version": 1, "version":', 1),
                "wrong risk": valid.replace("165000", "165001", 1),
                "wrong probe": valid.replace("probe:side_camera_corroborate", "probe:other"),
                "wrong type": valid.replace('"authority": false', '"authority": 0', 1),
                "authority": valid.replace('"authority": false', '"authority": true', 1),
                "changed replay": valid.replace(outcomes["independent"]["replay"], "sha256:" + "0" * 64, 1),
                "reused pair": valid.replace(outcomes["independent"]["decision"], outcomes["wait"]["decision"]),
                "different anchor": valid.replace(outcomes["independent"]["anchor"], "sha256:" + "0" * 64),
                "different basis": valid.replace(outcomes["independent"]["basis"], "sha256:" + "0" * 64),
            }
            for fault, altered in faults.items():
                with self.subTest(fault=fault):
                    self.assertNotEqual(valid, altered)
                    log.write_text(altered)
                    proc = subprocess.run(command, capture_output=True)
                    self.assertEqual(proc.returncode, 2, proc.stderr)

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
            run_dir = Path(td) / "agent-run"
            proc = subprocess.run(
                ["bash", str(SCRIPT), "--only-static", "--receipt-dir", str(run_dir)],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
            receipt_path = run_dir / "agent-receipt.json"
            self.assertTrue(receipt_path.is_file())
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["laneId"], "QL-AGENT-001")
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
            self.assertIn("incomplete QL-AGENT-001 receipt", refuse_partial.stderr)

            # Static-only verifier passes on clean bundle.
            ver = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertEqual(ver.returncode, 0, f"stderr={ver.stderr}")
            self.assertIn("[PASS] QL-AGENT-001 standalone verifier", ver.stdout)

            # Fault 1: Tampered log invalidates digest.
            log_file = run_dir / "agt-01-agent-schema-constitution.log"
            orig_bytes = log_file.read_bytes()
            log_file.write_bytes(orig_bytes + b"\ntampered")
            bad_digest = subprocess.run(
                ["bash", str(SCRIPT), "--verify-receipt", str(receipt_path), "--allow-static-only"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_digest.returncode, 0)
            log_file.write_bytes(orig_bytes)

            steps_path = run_dir / "agent-steps.jsonl"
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
            leaked_bytes = orig_bytes + b"\nBEGIN PRIVATE KEY\n"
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

    def test_full_ten_step_plan_mutations_cancellation_source_drift_and_controls(self) -> None:
        """RC-60 / RC-T53: full 10-step contract, every step mutation, source drift, mid-stage cancel, and control lanes."""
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
        self.assertEqual(len(plan), 10)

        # Build valid logs for all 10 steps (including real CASE_STEP framed evidence).
        def build_valid_log(step_id: str, argv: list[str]) -> bytes:
            if argv[0] == "python3":
                marker = verifier["STATIC"][argv[1]]
                return f"{marker}\n".encode("utf-8")
            if step_id == verifier["CASE_STEP"]:
                prefix = verifier["CASE_PREFIX"]
                outcomes = verifier["case_oracle"]()
                markers = [prefix + json.dumps(row) + "\n" for row in outcomes.values()]
                frames = []
                for target, names in verifier["CASE_ASSERTIONS"].items():
                    header = f"     Running tests/{target}.rs (target/debug/deps/{target}-abc)\n"
                    n = len(names)
                    body = f"running {n} tests\n" + "".join(f"test {name} ... ok\n" for name in sorted(names))
                    if target == verifier["SCHEDULER"]:
                        body += "".join(markers)
                    body += f"test result: ok. {n} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                    frames.append(prefix + "BEGIN\n" + header + body + prefix + "END\n")
                return "".join(frames).encode("utf-8")
            targets = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--test"]
            targets.extend(["lib"] * argv.count("--lib"))
            chunks = []
            for t in targets:
                hdr = "unittests src/lib.rs" if t == "lib" else f"tests/{t}.rs"
                chunks.append(
                    f"     Running {hdr} (target/debug/deps/{t}-abc)\n"
                    f"running 1 test\ntest {t}_contract_check ... ok\n"
                    "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
                )
            return "".join(chunks).encode("utf-8")

        with tempfile.TemporaryDirectory() as td:
            # Stage a minimal clean, real git repo copy of the lane contract scripts + manifest so
            # full-plan source_check (git HEAD/tree, sibling_closure, manifest_audit, Cargo.lock,
            # toolchain) runs deterministically without depending on uncommitted WIP in REPO!
            clean_repo = Path(td) / "clean-repo"
            for rel in (
                "Cargo.lock",
                "rust-toolchain.toml",
                "architecture/franken_imports.json",
                "architecture/dependency_allowlist.toml",
                "scripts/sibling_closure.py",
                "scripts/manifest_audit.py",
                "scripts/lanes/verify_test_lane.py",
                "scripts/lanes/agent.sh",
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
            subprocess.run(["git", "commit", "-q", "-m", "rc-t53 fixture"], cwd=clean_repo, check=True)

            clean_script = clean_repo / "scripts" / "lanes" / "agent.sh"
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

            run_dir = Path(td) / "full-agent"
            run_dir.mkdir()
            base_steps = []
            base_cmds = []
            base_logs: dict[str, bytes] = {}
            for step_id, pillar, argv in plan:
                data = build_valid_log(step_id, argv)
                base_logs[step_id] = data
                (run_dir / f"{step_id}.log").write_bytes(data)
                dig = "sha256:" + hashlib.sha256(data).hexdigest()
                base_steps.append({
                    "laneId": "QL-AGENT-001",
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
                "laneId": "QL-AGENT-001",
                "status": "passed",
                "cargoLockDigest": lock_digest,
                "toolchain": toolchain,
                "sourceCommit": head_commit,
                "sourceTree": head_tree,
                "siblingClosureDigest": sibling,
                "artifactManifestDigest": manifest_root,
                "commands": base_cmds,
            }

            def write_bundle(steps_rows, cmds_rows, receipt_obj, prod_rows=None):
                (run_dir / "agent-steps.jsonl").write_text(
                    "\n".join(json.dumps(r, separators=(",", ":")) for r in steps_rows) + "\n",
                    encoding="utf-8",
                )
                (run_dir / "commands.jsonl").write_text(
                    "\n".join(json.dumps(r, separators=(",", ":")) for r in (cmds_rows if prod_rows is None else prod_rows)) + "\n",
                    encoding="utf-8",
                )
                rec = dict(receipt_obj, commands=cmds_rows)
                (run_dir / "agent-receipt.json").write_text(json.dumps(rec), encoding="utf-8")

            write_bundle(base_steps, base_cmds, base_receipt)
            receipt_path = run_dir / "agent-receipt.json"

            # Baseline full verification passes deterministically and reports per-log + whole-run bounds!
            v1 = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
            v2 = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
            self.assertEqual(v1.returncode, 0, v1.stderr)
            self.assertEqual(v2.returncode, 0, v2.stderr)
            self.assertIn("[PASS] QL-AGENT-001 standalone verifier (full-5-pillar): 10 steps", v1.stdout)
            self.assertIn("[resource-bounds] lane=QL-AGENT-001 steps=10", v1.stdout)
            self.assertIn("peak_rss_kib=", v1.stdout)

            # 1. Remove each step individually -> MUST fail closed!
            for idx in range(len(plan)):
                with self.subTest(remove_step=plan[idx][0]):
                    write_bundle(base_steps[:idx] + base_steps[idx + 1:], base_cmds[:idx] + base_cmds[idx + 1:], base_receipt)
                    r = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
                    self.assertEqual(r.returncode, 2, r.stderr)

            # 2. Duplicate a step -> MUST fail closed!
            write_bundle(base_steps + [base_steps[0]], base_cmds + [base_cmds[0]], base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            # 3. Swap two adjacent steps -> MUST fail closed!
            swapped_s = list(base_steps)
            swapped_c = list(base_cmds)
            swapped_s[2], swapped_s[3] = swapped_s[3], swapped_s[2]
            swapped_c[2], swapped_c[3] = swapped_c[3], swapped_c[2]
            write_bundle(swapped_s, swapped_c, base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            # 4. Rename receipt command id (even with matching stepId/producer) -> MUST fail closed!
            renamed_c = [dict(c) for c in base_cmds]
            renamed_c[3]["id"] = "agt-03b-renamed"
            write_bundle(base_steps, renamed_c, base_receipt, prod_rows=base_cmds)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            # 5. Mid-stage cancellation (truncated at step 5) -> MUST fail closed!
            write_bundle(base_steps[:5], base_cmds[:5], base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )

            # 6. Zero-test filter in a Cargo log (even with recomputed digest) -> MUST fail closed!
            zero_log = (
                b"     Running tests/slo_agent_001_qualification_contract.rs (target/debug/deps/x)\n"
                b"running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n"
            )
            slo_id = "agt-03b-slo-core-qualification"
            (run_dir / f"{slo_id}.log").write_bytes(zero_log)
            zdig = "sha256:" + hashlib.sha256(zero_log).hexdigest()
            zs = [dict(r) for r in base_steps]
            zc = [dict(c) for c in base_cmds]
            zs[3]["outputDigest"] = zdig
            zc[3]["outputDigest"] = zdig
            write_bundle(zs, zc, base_receipt)
            self.assertEqual(
                subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, cwd=str(clean_repo)).returncode,
                2,
            )
            (run_dir / f"{slo_id}.log").write_bytes(base_logs[slo_id])

            # 7. Source / sibling / manifest / toolchain / Cargo.lock drift -> MUST fail closed!
            for key, bad_val in (
                ("sourceCommit", "git:" + "0" * 40),
                ("sourceTree", "git-tree:" + "0" * 40),
                ("siblingClosureDigest", "sha256:" + "0" * 64),
                ("artifactManifestDigest", "sha256:" + "0" * 64),
                ("toolchain", "nightly-1999-01-01"),
                ("cargoLockDigest", "sha256:" + "0" * 64),
            ):
                with self.subTest(source_drift=key):
                    bad_rec = dict(base_receipt, **{key: bad_val})
                    write_bundle(base_steps, base_cmds, bad_rec)
                    r = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
                    self.assertEqual(r.returncode, 2, r.stderr)

            # 8. Mutating a source file on disk (dirty manifest) -> MUST fail closed!
            write_bundle(base_steps, base_cmds, base_receipt)
            (clean_repo / "scripts" / "sibling_closure.py").write_text("# tampered\n", encoding="utf-8")
            dirty_r = subprocess.run(["bash", str(clean_script), "--verify-receipt", str(receipt_path)], capture_output=True, text=True, cwd=str(clean_repo))
            self.assertEqual(dirty_r.returncode, 2, dirty_r.stderr)

        # 8. Control runners (reference, perf, security, custody) expose consistent non-empty --list contracts!
        for lane_file, expected_id, min_steps in (
            ("reference.sh", "QL-REFERENCE-001", 10),
            ("perf.sh", "QL-PERF-001", 8),
            ("security.sh", "QL-SECURITY-001", 10),
            ("custody.sh", "QL-CUSTODY-001", 8),
        ):
            with self.subTest(control_lane=lane_file):
                out = subprocess.check_output(["bash", str(REPO / "scripts" / "lanes" / lane_file), "--list"], text=True)
                rows = [ln.split("\t") for ln in out.splitlines() if ln.strip()]
                self.assertGreaterEqual(len(rows), min_steps)
                self.assertEqual(len({r[2] for r in rows}), len(rows))
                for r in rows:
                    self.assertEqual(r[0], expected_id)


if __name__ == "__main__":
    unittest.main()
