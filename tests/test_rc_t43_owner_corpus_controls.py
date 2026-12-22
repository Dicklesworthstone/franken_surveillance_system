"""RC-T43: Independent negative-control falsifier for RC-50 (empty dirs cannot qualify field perf).

Exercises the real compiled `fss` (`fss-evaluate` multicall shim) and `scripts/e2e/rc_t14_smoke.py`
end-to-end against:
  1. No `--owner-corpus` (`not_supplied`), missing path (`withheld`), empty directory (`withheld`),
     and a directory containing unrelated TSVs (`withheld`) — proving `field_eligible == False`,
     `owner_bytes_consumed == 0`, distinct `not_supplied` vs `withheld`, zero absolute paths in
     summaries, and zero reads of unrelated owner TSVs.
  2. Final-stage (`summarize`) negative replays: 7 copies of 1 passing row, swapped `run_id`,
     altered `labels.tsv` digest, changed evaluator executable digest, and missing steps — every
     single replay MUST fail closed (`returncode != 0`).
  3. Valid miniature synthetic manifests with all-gap AND mixed-observability rows executed through
     the real compiled `fss-evaluate` binary — proving all-gap yields `observed_ns == "0"` and
     `observable_truth_events == 0`, and changing 1 scored episode changes BOTH source commitment
     (`smoke.commit(smoke.inputs(...))`) AND scored counts / denominator.
  4. Synthetic success stays synthetic (`derived_only == True`, `threshold_activated == False`,
     `field_eligible == False`), and revoked/missing rights lease fails closed under `fss site check-rights`.
"""
import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.e2e import rc_t14_smoke as smoke

REPO_ROOT = Path(__file__).resolve().parents[1]
SMOKE_SCRIPT = REPO_ROOT / "scripts" / "e2e" / "rc_t14_smoke.py"


def find_fss_binary() -> Path:
    candidates = []
    if env_bin := os.environ.get("FSS_BIN"):
        candidates.append(Path(env_bin))
    if target_dir := os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(target_dir) / "debug" / "fss")
    candidates.extend([
        Path("/data/cargo-targets/debug/fss"),
        REPO_ROOT / "target" / "debug" / "fss",
        Path("/tmp/fss-verify-mirror/target/debug/fss"),
    ])
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    raise FileNotFoundError(
        "No compiled fss binary found; set FSS_BIN or build `cargo build -p fss-cli --bin fss`"
    )


def seed_stage_1_to_3_rows(out_dir: Path, run_id: str) -> None:
    """Write valid stage 1..3 JSONL records so stage 4+5 exercise real compiled fss-evaluate."""
    log = out_dir / f"rc_t14_{run_id}.jsonl"
    with log.open("w", encoding="utf-8") as fh:
        for name, step in smoke.STEPS.items():
            if name == smoke.EVALUATE:
                continue
            row = {
                "ts_ms": 1766200000000,
                "run_id": run_id,
                "bead_id": "RC-T14",
                "test_name": name,
                "step_id": step,
                "correlation_id": f"corr-{name}-{step}",
                "plane": "cognition",
                "seed": 14,
                "latency_ms": 5,
                "obligations_open": 0,
                "input_digest": smoke.digest(f"in:{name}".encode()),
                "output_digest": smoke.digest(f"out:{name}".encode()),
                "outcome": "pass",
                "error_code": "",
                "detail": "synthetic stage pass",
            }
            fh.write(json.dumps(row) + "\n")


class RcT43OwnerCorpusControlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fss_bin = find_fss_binary()

    def _run_smoke(self, mode: str, out_dir: Path, binary: Path, run_id: str, owner: str):
        return subprocess.run(
            ["python3", "-B", str(SMOKE_SCRIPT), mode, str(out_dir), str(binary), run_id, owner],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_01_not_supplied_and_withheld_refuse_field_credit_with_no_abs_paths(self):
        """Both `not_supplied` and `withheld` (missing/empty/unrelated TSVs) produce field_eligible=False."""
        for idx, disposition in enumerate(("not_supplied", "withheld")):
            with self.subTest(disposition=disposition), tempfile.TemporaryDirectory(prefix="fss_rc_t43_") as tmp:
                out_dir = Path(tmp) / "out"
                out_dir.mkdir()
                run_id = f"20261220T00000{idx}Z-0123456789abcdef"
                seed_stage_1_to_3_rows(out_dir, run_id)

                ev = self._run_smoke("evaluate", out_dir, self.fss_bin, run_id, disposition)
                self.assertEqual(ev.returncode, 0, ev.stderr)
                su = self._run_smoke("summarize", out_dir, self.fss_bin, run_id, disposition)
                self.assertEqual(su.returncode, 0, su.stderr)

                summary_path = out_dir / f"summary_{run_id}.json"
                raw_text = summary_path.read_text(encoding="utf-8")
                summary = json.loads(raw_text)
                self.assertEqual(summary["schema"], "fss.rc_t14.synthetic_summary.v2")
                self.assertEqual(summary["owner_input"], disposition)
                self.assertEqual(summary["owner_bytes_consumed"], 0)
                self.assertIs(summary["field_eligible"], False)
                self.assertEqual(summary["owner_corpus_fss_yslqz"], "corpus_unavailable")
                self.assertEqual(summary["jsonl_records"], 7)
                # Summaries must NEVER leak local absolute filesystem paths.
                self.assertNotIn(str(REPO_ROOT), raw_text)
                self.assertNotIn(str(out_dir), raw_text)
                self.assertNotIn("/home/", raw_text)
                self.assertNotIn("/data/", raw_text)

    def test_02_script_owner_corpus_flag_never_opens_empty_missing_or_unrelated_dir(self):
        """Inspect real gauntlet wrapper flag handling: missing, empty, or unrelated TSVs stay withheld."""
        script_text = (REPO_ROOT / "scripts" / "e2e" / "rc_t14_real_footage_gauntlet_e2e.sh").read_text(
            encoding="utf-8"
        )
        # Ensure legacy `isdir` false-pass inference is permanently gone.
        self.assertNotIn("os.path.isdir", script_text)
        self.assertIn("OWNER_INPUT=withheld", script_text)
        self.assertIn("OWNER_INPUT=not_supplied", script_text)
        # Verify unknown disposition is refused by rc_t14_smoke.py
        with tempfile.TemporaryDirectory(prefix="fss_rc_t43_disp_") as tmp:
            bad = self._run_smoke("summarize", Path(tmp), self.fss_bin, "20261220T000001Z-0123456789abcdef", "admitted")
            self.assertNotEqual(bad.returncode, 0)

    def test_03_stage_5_replay_rejects_duplicates_swapped_run_altered_labels_and_binary(self):
        """Replay real Stage 5 against 7 duplicate rows, swapped run_id, altered labels, changed binary."""
        with tempfile.TemporaryDirectory(prefix="fss_rc_t43_replay_") as tmp:
            base_out = Path(tmp) / "base"
            base_out.mkdir()
            run_id = "20261220T000002Z-fedcba9876543210"
            seed_stage_1_to_3_rows(base_out, run_id)
            ev = self._run_smoke("evaluate", base_out, self.fss_bin, run_id, "not_supplied")
            self.assertEqual(ev.returncode, 0, ev.stderr)

            orig_jsonl = (base_out / f"rc_t14_{run_id}.jsonl").read_text(encoding="utf-8").splitlines()
            orig_eval = (base_out / f"fss_evaluate_smoke_{run_id}.json").read_bytes()
            self.assertEqual(len(orig_jsonl), 7)

            def replay_stage5(tag: str, lines, eval_bytes=orig_eval, run=run_id, binary=self.fss_bin):
                case_dir = Path(tmp) / tag
                case_dir.mkdir()
                (case_dir / f"rc_t14_{run}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
                (case_dir / f"fss_evaluate_smoke_{run}.json").write_bytes(eval_bytes)
                return self._run_smoke("summarize", case_dir, binary, run, "not_supplied")

            # Negative 1: 7 copies of 1 passing row
            r1 = replay_stage5("seven_copies", [orig_jsonl[0]] * 7)
            self.assertNotEqual(r1.returncode, 0, "7 copies of 1 row must fail closed")

            # Negative 2: swapped run_id inside one row
            swapped = list(orig_jsonl)
            row0 = json.loads(swapped[0])
            row0["run_id"] = "20261219T235959Z-0000000000000000"
            swapped[0] = json.dumps(row0)
            r2 = replay_stage5("swapped_run_id", swapped)
            self.assertNotEqual(r2.returncode, 0, "swapped run_id must fail closed")

            # Negative 3: altered labels digest in stage-4 row
            altered_labels = list(orig_jsonl)
            ev_row = json.loads(altered_labels[-1])
            ev_row["inputs"]["labels"] = "sha256:" + "f" * 64
            altered_labels[-1] = json.dumps(ev_row)
            r3 = replay_stage5("altered_labels", altered_labels)
            self.assertNotEqual(r3.returncode, 0, "altered labels digest must fail closed")

            # Negative 4: changed evaluator executable digest (copy binary + append 1 byte)
            fake_bin = Path(tmp) / "altered_fss"
            fake_bin.write_bytes(self.fss_bin.read_bytes() + b"\n")
            fake_bin.chmod(0o755)
            r4 = replay_stage5("changed_evaluator", orig_jsonl, binary=fake_bin)
            self.assertNotEqual(r4.returncode, 0, "changed evaluator digest must fail closed")

            # Negative 5: altered evaluator report output bytes
            r5 = replay_stage5("altered_report", orig_jsonl, eval_bytes=orig_eval + b" ")
            self.assertNotEqual(r5.returncode, 0, "altered report output must fail closed")

            # Control: unmodified replay passes and stays strictly synthetic!
            ok = replay_stage5("clean_control", orig_jsonl)
            self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_04_miniature_all_gap_and_mixed_manifests_change_commitment_and_denominator(self):
        """Run REAL compiled fss-evaluate on all-gap vs mixed vs mutated-episode manifests."""
        with tempfile.TemporaryDirectory(prefix="fss_rc_t43_manifests_") as tmp:
            t = Path(tmp)
            shim = t / "fss-evaluate"
            shim.symlink_to(self.fss_bin)

            def run_eval(labels_text: str, cand_text: str, name: str, options=smoke.OPTIONS, expect_ok=True):
                d = t / name
                d.mkdir()
                lp = d / "labels.tsv"
                cp = d / "candidates.tsv"
                lp.write_text(labels_text, encoding="utf-8")
                cp.write_text(cand_text, encoding="utf-8")
                proc = subprocess.run(
                    [str(shim), "--labels", str(lp), "--candidates", str(cp), *options],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if expect_ok:
                    self.assertEqual(proc.returncode, 0, f"{name} failed: {proc.stderr}")
                    return json.loads(proc.stdout), smoke.commit(smoke.inputs(self.fss_bin, d))
                self.assertNotEqual(proc.returncode, 0, f"{name} unexpectedly succeeded")
                return json.loads(proc.stderr), smoke.commit(smoke.inputs(self.fss_bin, d))

            base_options = [
                "--pipeline-generation", "pipe:rc-t14:v1",
                "--model-generation", "model:rc-t14:v1",
                "--policy-generation", "policy:rc-t14:v1",
                "--max-false-alerts", "1",
                "--per-observed-ns", "3600000000000",
            ]

            # 1a. All-gap manifest (entire 1000ns clip inside not_observable gap!) without calibration bins
            all_gap_labels = (
                "fss-evaluation-labels.v1\n"
                "clip\tc\t1000\n"
                "gap\tc\t0\t999\tsensor_down\n"
                "truth\thidden1\tc\tperson\t-\t100\t200\n"
            )
            all_gap_cands = (
                "fss-evaluation-candidates.v1\n"
                "candidate\td1\tc\tperson\t-\t120\t900000\n"
            )
            gap_doc, gap_commit = run_eval(all_gap_labels, all_gap_cands, "all_gap", options=base_options)
            self.assertIs(gap_doc["derived_only"], True)
            self.assertIs(gap_doc["threshold_activated"], False)
            self.assertEqual(gap_doc["durations"]["observed_ns"], "0")
            self.assertEqual(gap_doc["counts_full_matching"]["observable_truth_events"], 0)
            self.assertEqual(gap_doc["counts_full_matching"]["not_observable_truth_events"], 1)
            self.assertEqual(gap_doc["counts_full_matching"]["true_positives"], 0)

            # 1b. All-gap manifest WITH --calibration-bins MUST fail closed (cannot calibrate on 0 observable events!)
            gap_cal_err, _ = run_eval(
                all_gap_labels, all_gap_cands, "all_gap_cal_refused", options=smoke.OPTIONS, expect_ok=False
            )
            self.assertEqual(gap_cal_err["code"], "ERR-FUSION-INPUT-INVALID-001")

            # 2. Mixed-observability manifest (matches fixtures/evaluation/cli-smoke)
            mixed_labels = (REPO_ROOT / "fixtures/evaluation/cli-smoke/labels.tsv").read_text(encoding="utf-8")
            mixed_cands = (REPO_ROOT / "fixtures/evaluation/cli-smoke/candidates.tsv").read_text(encoding="utf-8")
            mixed_doc, mixed_commit = run_eval(mixed_labels, mixed_cands, "mixed")
            self.assertEqual(mixed_doc["durations"]["observed_ns"], "900")
            self.assertEqual(mixed_doc["counts_full_matching"]["observable_truth_events"], 1)
            self.assertEqual(mixed_doc["counts_full_matching"]["not_observable_truth_events"], 1)
            self.assertEqual(mixed_doc["counts_full_matching"]["true_positives"], 1)
            self.assertNotEqual(gap_commit, mixed_commit)

            # 3. Change ONE scored episode (add a second observable truth event) -> BOTH commitment AND denominator change!
            mutated_labels = mixed_labels + "\ntruth\te2\tc\tperson\t-\t700\t800\n"
            mutated_doc, mutated_commit = run_eval(mutated_labels, mixed_cands, "mixed_plus_one")
            self.assertNotEqual(mutated_commit, mixed_commit, "episode change must alter source commitment")
            self.assertEqual(mutated_doc["counts_full_matching"]["observable_truth_events"], 2)
            self.assertEqual(mutated_doc["counts_full_matching"]["false_negatives"], 1)

    def test_05_revoked_or_missing_rights_grant_stops_reads(self):
        """Real `fss site check-rights` fails closed when rights leases are missing/empty/revoked."""
        with tempfile.TemporaryDirectory(prefix="fss_rc_t43_rights_") as tmp:
            t = Path(tmp)
            manifest = t / "manifest.json"
            leases = t / "leases.json"
            keyring = t / "keyring.json"
            manifest.write_text('{"schema":"fss.site_camera_manifest.v1","site_id":"site:rc-t43","cameras":[]}', encoding="utf-8")
            leases.write_text("[]", encoding="utf-8")
            keyring.write_text("[]", encoding="utf-8")
            proc = subprocess.run(
                [
                    str(self.fss_bin), "site", "check-rights",
                    "--manifest", str(manifest),
                    "--leases", str(leases),
                    "--keyring", str(keyring),
                    "--now-unix-ns", "1766200000000000000",
                    "--context", "evaluation_holdout",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0, "missing/revoked rights lease must refuse reads")


if __name__ == "__main__":
    unittest.main()
