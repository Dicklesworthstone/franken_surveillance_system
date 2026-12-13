#!/usr/bin/env python3
"""Tests for scripts/e2e/cap_inspect.sh on the shared scripts/e2e/lib.sh harness, with a stub rch.

Every scratch path lives under the repo's git-ignored target/ directory; nothing is written to the
system temp directory or the ambient TMPDIR (the harness gets a sentinel TMPDIR that must stay
empty).
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/e2e/cap_inspect.sh"
SCRATCH_BASE = ROOT / "target" / "test-e2e-cap-inspect"

# (crate, target) in the order the script runs them.
TARGETS = [
    ("fss-object", "spool_inspect_contract"),
    ("fss-publication", "local_inspect_contract"),
    ("fss-ledger", "durable_inspect_contract"),
    ("fss-reference", "effect_journal_inspect_contract"),
]
TARGET_NAMES = [target for _, target in TARGETS]

ROSTERS: dict[str, tuple[str, ...]] = {
    "spool_inspect_contract": (
        "spool_differential_clean",
        "spool_differential_orphaned_staging",
        "spool_differential_corrupt_object",
        "spool_differential_foreign_entries",
        "spool_differential_symlink_entry",
        "spool_differential_legacy_spool",
        "spool_differential_missing_layout",
        "spool_limits_n_and_n_plus_one",
        "spool_limit_10k_orphaned_entries",
        "spool_read_only_tree_digest_proof",
        "spool_read_only_no_lock_created",
        "spool_read_only_recording_io_proof",
        "spool_read_only_copy_unprivileged",
        "spool_read_verified_payload_lock_free",
    ),
    "local_inspect_contract": (
        "local_cut_point_enumeration",
        "local_differential_clean",
        "local_cut_after_children_verified",
        "local_cut_after_manifest_body",
        "local_cut_after_root_temp_write",
        "local_cut_after_root_rename",
        "local_differential_corrupt_root_record",
        "local_differential_foreign_entries_and_symlinks",
        "local_differential_redundant_temp",
        "local_differential_legacy_spool",
        "local_differential_interrupted_migration",
        "local_differential_missing_layout",
        "local_limits_n_and_n_plus_one",
        "local_limit_10k_orphaned_entries",
        "local_read_only_tree_digest_proof",
        "local_read_only_no_lock_created",
        "local_read_only_recording_io_proof",
        "local_read_only_copy_unprivileged",
        "local_writer_detection_proc_locks_real_publisher",
        "local_writer_detection_held_and_released",
        "local_writer_detection_probe_race",
        "local_writer_detection_lock_table_cases",
        "local_writer_detection_lock_symlink_or_dir",
        "local_writer_detection_round3_cases",
        "local_read_verified",
        "linkage_after_root_durable_differential",
        "linkage_unbacked_claim_differential",
        "local_inspect_linkage",
        "linkage_read_only_recording_io_proof",
    ),
    "durable_inspect_contract": (
        "durable_append_phase_enumeration",
        "durable_differential_clean",
        "durable_phase_BodyWrite",
        "durable_phase_BodySync",
        "durable_phase_CommitWrite",
        "durable_phase_CommitSync",
        "durable_phase_ReconcileRead",
        "durable_phase_ReconcileTruncate",
        "durable_phase_ReconcileSync",
        "durable_phase_ReconcileSeek",
        "durable_differential_foreign_trailing_bytes",
        "durable_limits_n_and_n_plus_one",
        "durable_oversize_journal_rejected_before_read",
        "durable_missing_journal",
        "durable_invalid_layout",
        "durable_read_only_tree_digest_proof",
        "durable_read_only_recording_io_proof",
        "durable_read_only_copy_unprivileged",
    ),
    "effect_journal_inspect_contract": (
        "effect_journal_differential_clean",
        "effect_journal_differential_indeterminate_lost_ack",
        "effect_journal_differential_failed",
        "effect_journal_differential_cancelled",
        "effect_journal_differential_all_obligation_states",
        "effect_journal_differential_foreign_trailing_bytes",
        "effect_journal_limits_n_and_n_plus_one",
        "effect_journal_oversize_journal_rejected_before_read",
        "effect_journal_missing_journal",
        "effect_journal_invalid_layout",
        "effect_journal_read_only_tree_digest_proof",
        "effect_journal_read_only_recording_io_proof",
        "effect_journal_read_only_copy_unprivileged",
    ),
}
TOTAL_STEPS = sum(len(v) for v in ROSTERS.values())

# The stub emits exact roster CAPLOG records for the --test target it was asked to run,
# independent of FSS_EXPECTED_ROSTER (simulating the real Rust binaries so ambient env
# overrides or dropped script rosters are genuinely caught).
def _render_target_cases() -> str:
    blocks = []
    for target, steps in ROSTERS.items():
        quoted = " ".join(f'"{s}"' for s in steps)
        blocks.append(f'  {target}) STEPS=({quoted}) ;;')
    return "\n".join(blocks)


STUB = (
    r"""#!/usr/bin/env bash
echo "$@" >> "@CALLS@"
T=unknown; prev=""
for arg in "$@"; do
  if [[ "$prev" == "--test" ]]; then T="$arg"; fi
  prev="$arg"
done
STEPS=()
case "$T" in
@TARGET_CASES@
  *) echo "unknown test target: $T" >&2; exit 2 ;;
esac
pass_line() {
  printf 'CAPLOG {"step":"%s","verdict":"pass","exit":0,"duration_ms":1,"expected":{"count":%s},"observed":{"count":%s}}\n' "$1" "$2" "$2"
}
skip_line() {
  printf 'CAPLOG {"step":"%s","verdict":"skip","exit":1,"duration_ms":1,"expected":{},"observed":{"skip_reason":"privileged: create_new succeeded"}}\n' "$1"
}
emit_all_pass() {
  local idx=1
  for s in "${STEPS[@]}"; do
    pass_line "$s" "$idx"
    idx=$((idx + 1))
  done
}
case "${STUB_MODE:-pass}" in
  pass)
    emit_all_pass
    echo "test result: ok. ${#STEPS[@]} passed; 0 failed"
    exit 0 ;;
  pass_with_skip)
    local_n=${#STEPS[@]}
    for ((i = 0; i < local_n - 1; i++)); do
      pass_line "${STEPS[$i]}" "$((i + 1))"
    done
    skip_line "${STEPS[$((local_n - 1))]}"
    echo "test result: ok. ${#STEPS[@]} passed; 0 failed"
    exit 0 ;;
  partialroster)
    local_n=${#STEPS[@]}
    for ((i = 0; i < local_n - 1; i++)); do
      pass_line "${STEPS[$i]}" "$((i + 1))"
    done
    echo "test result: ok. $((local_n - 1)) passed; 0 failed"
    exit 0 ;;
  all_skip)
    for s in "${STEPS[@]}"; do
      skip_line "$s"
    done
    exit 0 ;;
  failverdict)
    printf 'CAPLOG {"step":"%s","verdict":"fail","exit":1,"duration_ms":1,"expected":{"count":1},"observed":{"count":2}}\n' "${STEPS[0]}"
    for ((i = 1; i < ${#STEPS[@]}; i++)); do
      pass_line "${STEPS[$i]}" "$((i + 1))"
    done
    exit 0 ;;
  e101)
    emit_all_pass
    exit 101 ;;
  nocaplog)
    echo "test result: ok. 0 passed; 0 failed"
    exit 0 ;;
  retry103)
    count=0
    if [[ -f "@COUNTER@" ]]; then count=$(cat "@COUNTER@"); fi
    count=$((count + 1))
    echo "$count" > "@COUNTER@"
    if (( count == 1 )); then exit 103; fi
    emit_all_pass
    exit 0 ;;
esac
""".replace("@TARGET_CASES@", _render_target_cases())
)


class TestE2eCapInspect(unittest.TestCase):
    def setUp(self) -> None:
        SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
        self.tmp_dir = tempfile.TemporaryDirectory(dir=SCRATCH_BASE, prefix="run-")
        self.tmp_path = Path(self.tmp_dir.name)
        self.bin_dir = self.tmp_path / "bin"
        self.bin_dir.mkdir()
        self.log_dir = self.tmp_path / "logs"
        self.log_dir.mkdir()
        self.tmpdir_env = self.tmp_path / "tmpdir"
        self.tmpdir_env.mkdir()
        self.calls_file = self.tmp_path / "stub_calls.txt"
        counter_file = self.tmp_path / "stub_counter.txt"
        stub = self.bin_dir / "rch"
        stub.write_text(
            STUB.replace("@CALLS@", str(self.calls_file)).replace("@COUNTER@", str(counter_file)),
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def run_harness(
        self,
        args: list[str] | None = None,
        mode: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        # The runner forwards either job limit to Cargo. Keep the default argv
        # independent of the host, and supply explicit limits through extra_env.
        env.pop("CARGO_BUILD_JOBS", None)
        env.pop("FSS_E2E_CARGO_JOBS", None)
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["FSS_E2E_LOG_DIR"] = str(self.log_dir)
        env["RCH_REQUIRE_REMOTE"] = "1"
        env["TMPDIR"] = str(self.tmpdir_env)
        if mode is not None:
            env["STUB_MODE"] = mode
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            ["bash", str(SCRIPT), *(args or [])],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(sorted(os.listdir(self.tmpdir_env)), [], "harness wrote into TMPDIR")
        return proc

    def records(self) -> list[dict]:
        suite_dir = self.log_dir / "cap_inspect"
        log_files = sorted(suite_dir.glob("run_*.log"))
        self.assertEqual(len(log_files), 1, f"expected exactly one run log in {suite_dir}")
        return [json.loads(line) for line in log_files[0].read_text(encoding="utf-8").splitlines() if line.strip()]

    def calls(self) -> list[str]:
        if not self.calls_file.exists():
            return []
        return [line for line in self.calls_file.read_text(encoding="utf-8").splitlines() if line.strip()]

    def expected_calls(self, jobs: int | None = None) -> list[str]:
        job_args = "" if jobs is None else f" -j {jobs}"
        return [
            f"exec -- cargo test -p {crate} --test {target} --locked --offline{job_args} -- --nocapture"
            for crate, target in TARGETS
        ]

    def step_records(self, records: list[dict]) -> list[tuple[str, str]]:
        return [(r["step"], r["verdict"]) for r in records[1:-1]]

    def test_list_flag(self) -> None:
        proc = self.run_harness(args=["--list"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.split(), TARGET_NAMES)
        self.assertEqual(self.calls(), [])

    def test_pass_summary(self) -> None:
        proc = self.run_harness(mode="pass")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.calls(), self.expected_calls())

        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)
        self.assertEqual(records[0]["step"], "env")
        expected_pairs = [(step, "pass") for target in TARGET_NAMES for step in ROSTERS[target]]
        self.assertEqual(self.step_records(records), expected_pairs)
        self.assertEqual(records[1]["expected"], {"count": 1})
        self.assertEqual(records[2]["observed"], {"count": 2})
        summary = records[-1]
        self.assertEqual(summary["step"], "summary")
        self.assertEqual(summary["verdict"], "pass")
        self.assertEqual(summary["steps"], TOTAL_STEPS)
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["repro"], str(SCRIPT))
        self.assertIn(f"E2E Log: {self.log_dir / 'cap_inspect' / 'run_0001.log'}", proc.stdout)

    def test_skip_never_passes_and_keeps_its_reason(self) -> None:
        proc = self.run_harness(mode="pass_with_skip")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)
        for record in records[1:-1]:
            if record["verdict"] == "skip":
                self.assertEqual(record["observed"], {"skip_reason": "privileged: create_new succeeded"})
        self.assertEqual(records[-1]["verdict"], "pass")
        self.assertEqual(
            [item["step"] for item in records[-1]["skipped"]],
            [ROSTERS[target][-1] for target in TARGET_NAMES],
        )

    def test_partial_roster_fails_closed(self) -> None:
        proc = self.run_harness(mode="partialroster", extra_env={"FSS_EXPECTED_ROSTER": ""})
        self.assertEqual(proc.returncode, 1)
        records = self.records()
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertEqual(
            summary["failures"],
            [f"{ROSTERS[target][-1]}:missing_from_roster" for target in TARGET_NAMES],
        )

    def test_all_skip_fails_closed(self) -> None:
        proc = self.run_harness(mode="all_skip")
        self.assertEqual(proc.returncode, 1)
        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertEqual(summary["failures"], [])
        self.assertEqual(summary["run_failures"], ["all_steps_skipped"])

    def test_fail_verdict_fails(self) -> None:
        proc = self.run_harness(mode="failverdict")
        self.assertEqual(proc.returncode, 1)
        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)
        summary = records[-1]
        self.assertEqual(summary["verdict"], "fail")
        self.assertEqual(summary["failures"], [ROSTERS[target][0] for target in TARGET_NAMES])

    def test_cargo_exit_nonzero_fails(self) -> None:
        proc = self.run_harness(mode="e101")
        self.assertEqual(proc.returncode, 1)
        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)
        self.assertEqual(records[-1]["failures"], [])
        self.assertEqual(records[-1]["run_failures"], ["cargo_test_failed"])

    def test_no_caplog_fails_closed(self) -> None:
        proc = self.run_harness(mode="nocaplog")
        self.assertEqual(proc.returncode, 1)
        records = self.records()
        self.assertEqual(records[-1]["run_failures"], ["no_caplog_emitted"])
        self.assertEqual(records[-1]["verdict"], "fail")
        self.assertEqual(len(records[-1]["failures"]), TOTAL_STEPS)

    def test_e103_retry_success(self) -> None:
        proc = self.run_harness(
            mode="retry103",
            extra_env={"CARGO_BUILD_JOBS": "6", "FSS_E2E_CARGO_JOBS": "2"},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        expected = self.expected_calls(jobs=2)
        self.assertEqual(self.calls(), [expected[0], *expected])
        records = self.records()
        self.assertEqual(len(records), 1 + TOTAL_STEPS + 1)

    def test_job_limits_on_selected_target(self) -> None:
        for limits, jobs in [
            ({"CARGO_BUILD_JOBS": "6"}, 6),
            ({"FSS_E2E_CARGO_JOBS": "0", "CARGO_BUILD_JOBS": "3"}, 3),
            ({"FSS_E2E_CARGO_JOBS": "auto", "CARGO_BUILD_JOBS": "-1"}, None),
        ]:
            with self.subTest(limits=limits):
                before = self.calls()
                proc = self.run_harness(args=["--only", "local_inspect_contract"], extra_env=limits)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(self.calls(), [*before, self.expected_calls(jobs)[1]])

    def test_only_flag_runs_the_named_target(self) -> None:
        proc = self.run_harness(args=["--only", "local_inspect_contract"], mode="pass")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.calls(), [self.expected_calls()[1]])
        records = self.records()
        roster = ROSTERS["local_inspect_contract"]
        self.assertEqual(records[-1]["steps"], len(roster))
        self.assertEqual(self.step_records(records), [(step, "pass") for step in roster])

    def test_selected_steps_run_each_owning_roster_once(self) -> None:
        selected = "spool_differential_clean,spool_limits_n_and_n_plus_one,durable_missing_journal"
        proc = self.run_harness(args=["--only", selected])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.calls(), self.expected_calls()[::2])
        roster = ROSTERS["spool_inspect_contract"] + ROSTERS["durable_inspect_contract"]
        self.assertEqual(self.step_records(self.records()), [(step, "pass") for step in roster])

    def test_unknown_selection_refuses_without_dispatch(self) -> None:
        proc = self.run_harness(args=["--only", "missing_inspect_target"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(self.records()[-1]["run_failures"], ["no_steps_executed"])

    def test_rosters_exclude_ignored_rust_tests_and_match_script(self) -> None:
        script_src = SCRIPT.read_text(encoding="utf-8")
        var_map = {
            "spool_inspect_contract": "_SPOOL_ROSTER",
            "local_inspect_contract": "_LOCAL_ROSTER",
            "durable_inspect_contract": "_DURABLE_ROSTER",
            "effect_journal_inspect_contract": "_EFFECT_JOURNAL_ROSTER",
        }
        for crate, target in TARGETS:
            var = var_map[target]
            m = re.search(rf"^{re.escape(var)}=\((.*?)\)", script_src, flags=re.M | re.S)
            self.assertIsNotNone(m, f"missing {var} in {SCRIPT}")
            script_steps = tuple(
                tok
                for line in m.group(1).splitlines()
                for tok in line.split("#", 1)[0].split()
            )
            self.assertEqual(script_steps, ROSTERS[target])

            rs_path = ROOT / "crates" / crate / "tests" / f"{target}.rs"
            rs_lines = rs_path.read_text(encoding="utf-8").splitlines()
            ignored: set[str] = set()
            for idx, line in enumerate(rs_lines):
                if line.lstrip().startswith("#[ignore"):
                    block = "\n".join(rs_lines[idx : idx + 20])
                    for hit in re.finditer(r'CapStep::new\("([^"]+)"\)', block):
                        ignored.add(hit.group(1))
            self.assertTrue(ignored, f"expected ignored unprivileged test in {rs_path}")
            self.assertEqual(
                set(script_steps) & ignored,
                set(),
                f"{SCRIPT} must not pin #[ignore]d steps {ignored} for default cargo test",
            )
            literal_steps = set(re.findall(r'CapStep::new\("([^"]+)"\)', "\n".join(rs_lines)))
            missing = (literal_steps - ignored) - set(script_steps)
            self.assertEqual(missing, set(), f"unpinned non-ignored steps in {rs_path}: {missing}")


if __name__ == "__main__":
    unittest.main()
