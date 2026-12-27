#!/usr/bin/env bash
# QL-SCALE-001 — Crash-Cut (SIGKILL) Recovery & 100-Camera / 1M-Commit Scale Benchmark Lane.
#
# Usage:
#   scripts/lanes/scale_benchmark.sh          # Full 1,000,000-commit / 100-camera / 56-SIGKILL campaign
#   scripts/lanes/scale_benchmark.sh --fast   # Fast smoke mode (100k commits + full 56-SIGKILL campaign)
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

FAST_MODE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --fast)
      FAST_MODE=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--fast]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${FSS_QUALIFY_TARGET_DIR:-$ROOT/target}}"
# Keep each invocation's inputs together. An early exit must leave no
# previous campaign in the directory the reader is about to consume.
scale_root="${FSS_SCALE_BENCHMARK_BUNDLE_DIR:-${FSS_SCALE_LOG_DIR:-$ROOT/target/test-logs/scale-benchmark}}"
mkdir -p "$scale_root"
FSS_SCALE_LOG_DIR="$(mktemp -d "$scale_root/run.XXXXXXXX")"
export FSS_SCALE_LOG_DIR
export FSS_SCALE_RUN_ID="${FSS_SCALE_LOG_DIR##*/}"

# Cargo may see older mtimes when one target is reused across two exports.
# Use the same checked input as the installed CLI. Unset inherited Git values
# before applying the smaller set of fields produced for a Git-free archive.
unset FSS_BUILD_SOURCE_MODE FSS_BUILD_CLEAN_TREE FSS_BUILD_ADMISSION_DIGEST
unset FSS_BUILD_MANIFEST_ROOT FSS_BUILD_GIT_COMMIT FSS_BUILD_GIT_TREE
python3 -B scripts/tree_admission_check.py --root "$ROOT" --json > "$FSS_SCALE_LOG_DIR/source_before.json"
binding="$(python3 -B - "$FSS_SCALE_LOG_DIR/source_before.json" <<'BINDING'
import json
from pathlib import Path
import sys
from scripts.tree_admission_check import build_env_vars

for key, value in build_env_vars(json.loads(Path(sys.argv[1]).read_bytes())).items():
    print(f"{key}={value}")
BINDING
)"
while IFS='=' read -r key value; do
  case "$key" in
    FSS_BUILD_GIT_COMMIT|FSS_BUILD_GIT_TREE|FSS_BUILD_SOURCE_MODE|FSS_BUILD_MANIFEST_ROOT|FSS_BUILD_CLEAN_TREE|FSS_BUILD_ADMISSION_DIGEST)
      export "$key=$value" ;;
    *) printf 'unexpected scale source binding\n' >&2; exit 1 ;;
  esac
done <<< "$binding"

if [[ "$FAST_MODE" -eq 1 ]]; then
  export FSS_SCALE_FAST=1
  commits=100000
else
  unset FSS_SCALE_FAST || true
  commits=1000000
fi

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then
  RUN=(rustup run "$TOOLCHAIN")
else
  RUN=()
fi

CMD1="${RUN[*]} cargo test --locked --release --offline -p fss-projection-store --test scale_million_commit_benchmark -- --nocapture"
CMD2="${RUN[*]} cargo test --locked --release --offline -p fss-projection-store --test scale_sigkill_e2e -- --nocapture"
CMD3="${RUN[*]} cargo test --locked --release --offline -p fss-reference --test scale_migration_sigkill_e2e -- --nocapture"

echo "[QL-SCALE-001] Mode: $([[ "$FAST_MODE" -eq 1 ]] && echo fast || echo full)"
echo "[QL-SCALE-001] Artifacts dir: $FSS_SCALE_LOG_DIR"
# The three tests own independent evidence. Retain all three results after a
# timing miss, but never publish a passing report if any producer failed.
producer_status=0
record_failure() {
  printf '[QL-SCALE-001] %s failed with exit %s\n' "$1" "$2" >&2
  producer_status="$2"
}
echo "[QL-SCALE-001] Step 1/3: 100 cameras, $commits commits..."
"${RUN[@]}" cargo test --locked --release --offline -p fss-projection-store \
  --test scale_million_commit_benchmark -- --nocapture || record_failure scale "$?"

echo "[QL-SCALE-001] Step 2/3: 50-cut real OS SIGKILL crash-recovery campaign..."
"${RUN[@]}" cargo test --locked --release --offline -p fss-projection-store \
  --test scale_sigkill_e2e -- --nocapture || record_failure storage "$?"

echo "[QL-SCALE-001] Step 3/3: v1->v2 migration SIGKILL recovery & orient speedup..."
"${RUN[@]}" cargo test --locked --release --offline -p fss-reference \
  --test scale_migration_sigkill_e2e -- --nocapture || record_failure migration "$?"

echo "[QL-SCALE-001] Aggregating consolidated proof bundle..."
python3 -B scripts/tree_admission_check.py --root "$ROOT" --json > "$FSS_SCALE_LOG_DIR/source_after.json"
if python3 -B - "$FSS_SCALE_LOG_DIR" "$FAST_MODE" "$CMD1" "$CMD2" "$CMD3" "$producer_status" <<'PYEOF'
import hashlib
import json
import math
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

from scripts.json_instance_validate import JsonInstanceValidationError, parse_strict_json
from scripts.scale_orientation import verify_orientation
from scripts.scale_restarts import verify_restarts
from scripts.tree_admission_check import build_env_vars

log_dir = Path(sys.argv[1])
fast_mode = sys.argv[2] == "1"
cmd1, cmd2, cmd3 = sys.argv[3], sys.argv[4], sys.argv[5]

def read_cmd(args):
    try:
        out = subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True).strip()
        return out
    except Exception:
        return "unknown"

PHASES = (
    "pack_append_rotation", "post_pack_pre_root_publish", "ledger_epoch_checkpoint",
    "pack_compaction_unlink", "mvcc_wal_snapshot",
)
MIGRATION = (
    "reserve_destination", "stream_ledger", "pack_objects", "publish_virtual_roots",
    "materialize_projections", "copy_effects_and_agent",
)
input_sha256 = {}
line_digests = {}
restart_lines = []
workers = {}
run_id = os.environ.get("FSS_SCALE_RUN_ID", log_dir.name)
SHA = r"sha256:[0-9a-f]{64}"

def require(condition, label):
    if not condition:
        sys.exit(f"[QL-SCALE-001] Invalid evidence at {label}")

def read_input(name):
    path = log_dir / name
    require(path.is_file() and not path.is_symlink(), name)
    require(0 < path.stat().st_size <= 64 * 1024 * 1024, name)
    raw = path.read_bytes()
    input_sha256[name] = hashlib.sha256(raw).hexdigest()
    return raw

def source_admission():
    before = parse_strict_json(read_input("source_before.json").decode("utf-8"))
    after = parse_strict_json(read_input("source_after.json").decode("utf-8"))
    for observation in (before, after):
        fields(observation, "scale source", schema="fss.tree_admission_check.v1",
               clean_tree=True, disposition="qualified_clean", errors=[], error_ids=[],
               staged_change_count=0, unstaged_change_count=0, untracked_file_count=0)
        for key in ("missing_indexed_paths", "manifest_missing", "manifest_mismatched", "root_junk_files",
                    "symlink_escapes", "unreadable_paths", "staged_changes", "unstaged_changes",
                    "untracked_files", "git_porcelain"):
            fields(observation, "clean scale source", **{key: []})
        count(observation, "manifest_entry_count", 1)
        count(observation, "elapsed_us")
        require(re.fullmatch(SHA, observation["manifest_root_sha256"]), "source manifest")
        if observation["source_kind"] == "archive_snapshot":
            fields(observation, "archive identity", git_commit_sha=None, git_tree_sha256=None)
        else:
            fields(observation, "Git identity", source_kind="git_checkout")
            require(all(re.fullmatch(r"[0-9a-f]{40}", observation[k])
                        for k in ("git_commit_sha", "git_tree_sha256")), "Git identity")
    expected = build_env_vars(before)
    require(expected == build_env_vars(after), "source changed during scale campaign")
    return expected["FSS_BUILD_ADMISSION_DIGEST"]

def load(name):
    raw = read_input(name)
    text = raw.decode("utf-8")
    if name.endswith(".jsonl"):
        require(text.endswith("\n"), name)
        lines = text.splitlines()
        if name == "scale_restarts.jsonl":
            require(len(lines) == 25, name)
            restart_lines.extend(raw.splitlines(keepends=True))
        line_digests[name] = [sha(s) for s in lines]
        rows = [parse_strict_json(s) for s in lines]
    else:
        rows = [parse_strict_json(text)]
    owner = name.split("_", 1)[0]
    for row in rows:
        fields(row, name, run_id=run_id, admission_digest=admission_digest)
        worker = row["producer_digest"]
        require(type(worker) is str and re.fullmatch(SHA, worker), "producer")
        require(worker == workers.setdefault(owner, worker), "mixed producer")
    return rows if name.endswith(".jsonl") else rows[0]

def sha(text):
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()

def fields(row, label, **expected):
    # Python's ordinary equality lets 1 stand in for true and 0.0 for 0.
    require(isinstance(row, dict), label)
    for key, value in expected.items():
        require(key in row and type(row[key]) is type(value) and row[key] == value, f"{label}.{key}")

def count(row, key, minimum=0):
    v = row[key]
    require(type(v) is int and minimum <= v < 2**64, key)
    return v

def number(row, key):
    v = row[key]
    require(type(v) in (int, float) and math.isfinite(v) and v >= 0, key)
    return v

def inventory(event, phase):
    pack = {"objects", "objects/packs", "objects/index", "objects/roots"}
    ledger = {"epochs", "checkpoints"}
    mixed = phase == "mvcc_wal_snapshot"
    if mixed:
        required = ({"ledger", "packs", "projections", "projections/mvcc"}
                    | {"ledger/" + p for p in ledger} | {"packs/" + p for p in pack})
        quarantine = {"ledger/quarantine", "ledger/checkpoints/quarantine",
                      "projections/mvcc/quarantine"}
    elif phase == "ledger_epoch_checkpoint":
        required = ledger
        quarantine = {"quarantine", "checkpoints/quarantine"}
    else:
        required, quarantine = pack, set()
    directories = event["directories"]
    require(type(directories) is list and all(type(d) is str for d in directories)
            and directories == sorted(set(directories)), "unique inventory directories")
    scope = set(directories)
    require(required <= scope <= required | quarantine, "storage inventory scope")
    files = count(event, "files", 1)
    entries = event["stages"]
    require(type(entries) is list and len(entries) <= min(256, files)
            and len(scope) + files <= 65_536, "storage inventory counts")
    stages = {}
    total = 0
    for entry in entries:
        path = entry["path"]
        digest = entry["digest"]
        size = count(entry, "bytes")
        require(type(path) is str and 0 < len(path) <= 512 and path not in stages
                and path.rpartition("/")[0] in scope, "staging file path")
        require(type(digest) is str and re.fullmatch(SHA, digest), "staging digest")
        if size == 0:
            require(digest == sha(""), "empty staging file")
        stages[path] = (size, digest)
        total += size
    require(list(stages) == sorted(stages) and total <= 512*1024*1024, "staging inventory")
    return scope, stages

def verify_stages(phase, before, opened, final):
    # Only newly generated stores are admitted. A fresh quarantine target
    # has no collision. Each retained file must have the pre-open identity.
    scope, stages = inventory(before, phase)
    require(not any(d.endswith("quarantine") for d in scope), "fresh storage cut")
    retained = {}
    prefix = "ledger/" if phase == "mvcc_wal_snapshot" else ""
    pack = "packs/" if phase == "mvcc_wal_snapshot" else ""
    for path, identity in stages.items():
        leaf = path.rsplit("/", 1)[1]
        if re.fullmatch(prefix + r"epochs/\.[0-9]{16}\.fssj\.tmp", path):
            dst = prefix + "quarantine/" + leaf + ".interrupted"
        elif re.fullmatch(prefix + r"checkpoints/\.seq-[0-9]{20}\.fssc\.tmp", path):
            dst = prefix + "checkpoints/quarantine/" + leaf + ".interrupted"
        elif path == "projections/mvcc/.mvcc.snap.tmp":
            dst = "projections/mvcc/quarantine/.mvcc.snap.tmp.interrupted-0001"
        else:
            require(re.fullmatch(pack + r"objects/(?:index/pack-(?:boundary\.fssb|index\.fssi)"
                                 r"|roots/catalog\.snap|packs/pack-[0-9]{8}-[0-9]{12}\.pack\.compact)\.tmp",
                                 path), "pack stage")
            continue
        retained[dst] = identity
    for event in (opened, final):
        current, observed = inventory(event, phase)
        require(scope <= current and observed == retained, "unrecovered stage or quarantine drift")
        scope = current
    return len(stages), len(retained)

def cut_log(name, cuts, migration=False):
    events = load(name + "_attempts.jsonl")
    order = (("scheduled", "interrupted", "recovered", "verified") if migration else
             ("scheduled", "interrupted", "before_open", "after_open", "recovered",
              "after_verification", "verified"))
    stride = len(order)
    require(len(events) == len(cuts) * stride, "complete cut histories")
    measured = staged = retained = 0
    for offset, row in enumerate(cuts):
        phase = row["stage" if migration else "category"]
        steps = events[offset*stride:(offset+1)*stride]
        times = []
        for event, expected in zip(steps, order):
            fields(event, "cut event", schema="fss.scale_cut_attempt.v1", cut_index=offset+1,
                   phase=phase, event=expected)
            times.append(count(event, "elapsed_us"))
        require(times == sorted(times) and times[-1] > 0, "cut clock")
        if migration:
            start, kill, recovery, verified = steps
        else:
            start, kill, before, opened, recovery, final, verified = steps
            found, kept = verify_stages(phase, before, opened, final)
            measured += 1
            staged += found
            retained += kept
        fields(kill, "observed signal", signal=9, ready=True)
        fields(verified, "verified result", result=line_digests[name + ".jsonl"][offset])
        acks = kill["acks"]
        require(type(acks) is list and 0 < len(acks) <= 200000
                and all(type(s) is str and len(s) <= 256 for s in acks), "acknowledgments")
        if migration:
            fields(start, "migration input", delay_us=0, source=cuts[0]["source_digest"])
            require(re.fullmatch(SHA, start["source"]), "migration source")
            fields(row, "migration prefix", recovered_files=count(recovery, "prefix", 1),
                   source_digest=start["source"])
            require(acks == ["KILL_NOW:" + phase], "migration cut point")
        else:
            delay = count(row, "delay_us", 1)
            c = offset % 10
            require(times[1] >= delay, "interruption before scheduled delay")
            fields(start, "storage input", delay_us=delay,
                   source=sha(f"fss.storage_cut_input.v1:{phase}:{c}:{delay}"))
            fields(row, "storage prefix", recovered_count=count(recovery, "prefix", 1))
            storage_progress(phase, row, c, acks)
    return dict(measured_storage_cuts=measured, stages_before_open=staged,
                stages_preserved=retained, pack_stages_cleared=staged-retained)

def storage_progress(phase, row, c, acks):
    compact = phase == "pack_compaction_unlink"
    token = dict(zip(PHASES, ("ACK_OBJ", "ACK_ROOT", "ACK_SEQ", "ACK_HELD", "ACK_TRIPLE")))[phase]
    acknowledged = compactions = last_round = 0
    for ack in acks:
        if compact and ack.startswith("ACK_COMPACT:"):
            receipts = ack.split(":")[1:]
            require(len(receipts) == 4 and all(re.fullmatch(r"[0-9]{1,12}", n)
                                               for n in receipts), "compaction progress")
            wave, scanned, empty, rewritten = map(int, receipts)
            require(last_round < wave <= 10000 and 0 < empty + rewritten <= scanned
                    and acknowledged == min(wave, 4) * 3,
                    "compaction work")
            last_round = wave
            compactions += 1
        elif token in ("ACK_SEQ", "ACK_TRIPLE"):
            acknowledged += 1
            require(re.fullmatch(f"{token}:{acknowledged}:{SHA}:{SHA}", ack), "ledger prefix")
        else:
            index = 4 * acknowledged + 1 if compact else acknowledged
            root = f"sigkill-cut-{c:02}:root:{index:06}:" if token == "ACK_ROOT" else ""
            # Regenerate the known 2 KiB worker input without trusting an
            # object name, a repaired store or the producer's counters.
            seed = f"{phase}:{c:03}:{index:08}".encode()
            payload = bytes((seed[i % len(seed)] + ((i * 31) ^ index)) & 255 for i in range(2048))
            expected = hashlib.sha256(payload).hexdigest()
            require(ack == f"{token}:{index}:{root}sha256:{expected}", "object prefix")
            acknowledged += 1
    fields(row, "durable progress", pre_kill_acks=acknowledged,
           completed_compactions=compactions if compact else None)
    if compact:
        require(0 < compactions and 3 <= acknowledged <= 12, "completed compaction")
    else:
        require(acknowledged >= {"ACK_OBJ": 8, "ACK_ROOT": 8, "ACK_SEQ": 7, "ACK_TRIPLE": 4}[token],
                "required pre-cut work")

def storage_evidence(rows):
    require(len(rows) == 51, "storage roster")
    cuts = rows[:-1]
    categories = {}
    scrubs = 0
    for i, row in enumerate(cuts):
        phase = PHASES[i // 10]
        fields(row, f"storage[{i+1}]", schema="fss.sigkill_campaign.v2", record_type="cut",
               cut_index=i+1, category=phase, status="pass", failure_disposition=None,
               killed_by_sigkill=True, data_loss_count=0, partial_roots_count=0,
               orphan_files_after_recovery=0,
               projection_equivalent=True if phase == "mvcc_wal_snapshot" else None)
        count(row, "delay_us", 1)
        count(row, "elapsed_ms", 1)
        count(row, "recovered_count", count(row, "pre_kill_acks", 1))
        if phase == "ledger_epoch_checkpoint":
            # This cut opens only the epoch ledger and verifies the complete
            # chain. It has no pack scrub or pack truncation measurement.
            fields(row, phase, scrubber_clean=None, scrubbed_objects=None,
                   truncated_tail_bytes=None)
        else:
            fields(row, phase, scrubber_clean=True)
            count(row, "scrubbed_objects", 1)
            count(row, "truncated_tail_bytes")
            scrubs += 1
        categories[phase] = categories.get(phase, 0) + 1
    stages = cut_log("sigkill_campaign", cuts)
    totals = dict(
        total_cuts=len(cuts), categories=len(categories), cuts_per_category=10,
        data_loss_total=sum(c["data_loss_count"] for c in cuts),
        partial_roots_total=sum(c["partial_roots_count"] for c in cuts),
        orphans_total=sum(c["orphan_files_after_recovery"] for c in cuts),
        all_scrubber_clean=all(c["scrubber_clean"] for c in cuts if c["scrubber_clean"] is not None),
        all_projection_equivalent=all(c["projection_equivalent"] for c in cuts
                                      if c["projection_equivalent"] is not None),
    )
    fields(rows[-1], "storage summary", schema="fss.sigkill_campaign.v2",
           record_type="summary", **totals)
    return totals, categories, scrubs, stages

def migration_evidence(rows):
    require(len(rows) == len(MIGRATION) + 1, "migration roster")
    for i, stage in enumerate(MIGRATION, 1):
        fields(rows[i-1], f"migration[{i}]", schema="fss.migration_scale.v1",
               record_type="sigkill_cut", stage=stage, cut_index=i, killed_by_sigkill=True,
               sentinel_present=True, source_v1_untouched=True,
               error_id="ERR-DEPLOYMENT-MIGRATE-INCOMPLETE-001")
    cut_log("migration_speedup", rows[:-1], migration=True)
    summary = rows[-1]
    fields(summary, "migration summary", schema="fss.migration_scale.v2",
           record_type="speedup_summary", sigkill_cuts_passed=len(MIGRATION),
           equivalence_verified=True, events_migrated=24, holds_migrated=4, masks_migrated=8)
    for key in ("batches_migrated", "objects_migrated", "roots_migrated", "tombstones_migrated"):
        count(summary, key, 1)
    require(number(summary, "migration_wall_ms") > 0, "migration duration")
    samples = load("migration_orient.jsonl")
    return summary, verify_orientation(summary, samples, input_sha256["migration_orient.jsonl"],
                                       rows[0]["source_digest"])

def scale_evidence(report, series):
    milestones = ([1000, 10000, 25000, 50000, 100000] if fast_mode
                  else [1000, 10000, 100000, 500000, 1000000])
    fields(report, "workload", schema="fss.scale_million_report.v2",
           mode="fast" if fast_mode else "full", cameras=100,
           total_commits=milestones[-1], total_waves=milestones[-1] // 5000 + 1,
           commits_per_wave=5000, full_scrub_verdict="clean")
    count(report, "full_scrub_passes", 1)
    require(len(series) == len(milestones), "milestone count")
    for row, commits in zip(series, milestones):
        fields(row, "milestone", schema="fss.scale_timeseries.v2",
               commits=commits, waves=commits // 5000 + 1)
    last = series[-1]
    def canonical(value):
        return json.dumps(value, sort_keys=True, allow_nan=False)
    require(canonical(report["milestones"]) == canonical(series)
            and canonical(report["final_milestone"]) == canonical(last), "series replay")
    roots = count(report, "total_roots_published")
    events = count(report, "total_events_created")
    fields(last, "final totals", total_roots_published=roots, total_events_created=events)
    gates = {
        **verify_restarts(series, load("scale_restarts.jsonl"), restart_lines),
        "realtime_factor_lt_0_3x": number(report, "real_time_factor_10hz_per_cam") < 0.30,
        "peak_rss_lt_512_mib": number(report, "peak_rss_mib") < 512,
        "roots_target_met": roots >= (10000 if fast_mode else 100000),
        "events_target_met": events >= (1000 if fast_mode else 5000),
    }
    require(set(report["slo_gates"]) == set(gates), "scale gate roster")
    fields(report["slo_gates"], "scale gates", **gates)
    return gates

try:
    require(re.fullmatch(r"run\.[a-zA-Z0-9]{8}", run_id) and log_dir.name == run_id,
            "campaign directory")
    admission_digest = source_admission()
    sigkill_summary, by_category, scrub_count, stages = storage_evidence(load("sigkill_campaign.jsonl"))
    mig_summary, orientation_gates = migration_evidence(load("migration_speedup.jsonl"))
    scale_report = load("scale_million_report.json")
    slo_gates = scale_evidence(scale_report, load("scale_timeseries.jsonl"))
    require(len(set(workers.values())) == 3, "distinct producers")
    producer_exit = int(sys.argv[6]) if len(sys.argv) == 7 else None
    require(len(sys.argv) in (6, 7) and (producer_exit is None or 0 <= producer_exit <= 255),
            "producer status")
except (JsonInstanceValidationError, KeyError, TypeError, ValueError, OSError,
        OverflowError, RecursionError) as exc:
    sys.exit(f"[QL-SCALE-001] Malformed evidence ({type(exc).__name__})")

by_category["migration_v1_to_v2"] = mig_summary["sigkill_cuts_passed"]
total_sigkill_cuts = sum(by_category.values())
slo_gates["sigkill_campaign_56_cuts_zero_loss"] = total_sigkill_cuts == 56
slo_gates["migration_equivalence_verified"] = mig_summary["equivalence_verified"]
slo_gates.update(orientation_gates)
if producer_exit is not None:
    slo_gates["all_producers_exited_successfully"] = producer_exit == 0
all_slos_pass = all(slo_gates.values())

platform_info = {
    "system": platform.system(),
    "release": platform.release(),
    "machine": platform.machine(),
    "uname": read_cmd(["uname", "-a"]),
    "cpu_brand": read_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]),
    "cpu_count": os.cpu_count(),
    "mem_bytes": read_cmd(["sysctl", "-n", "hw.memsize"]),
}

consolidated = {
    "schema": "fss.scale_benchmark_report.v3",
    "admission_digest": admission_digest,
    "producer_exit": producer_exit,
    "evidence_scope": "producer_and_reader" if producer_exit is not None else "reader_only",
    "lane_id": "QL-SCALE-001",
    "run_id": run_id,
    "producer_digests": workers,
    "mode": "fast" if fast_mode else "full",
    "status": "PASS" if all_slos_pass else "FAIL",
    "platform": platform_info,
    "commands": [cmd1, cmd2, cmd3],
    "input_sha256": input_sha256,
    "scale_benchmark": scale_report,
    "sigkill_campaign": {
        "total_sigkill_cuts": total_sigkill_cuts,
        "core_storage_cuts": sigkill_summary["total_cuts"],
        "migration_cuts": mig_summary["sigkill_cuts_passed"],
        "applicable_pack_scrubs": scrub_count,
        **stages,
        "applicable_projection_replays": by_category["mvcc_wal_snapshot"],
        "cuts_by_category": by_category,
        "data_loss_total": sigkill_summary["data_loss_total"],
        "partial_roots_total": sigkill_summary["partial_roots_total"],
        "orphans_total": sigkill_summary["orphans_total"],
        "all_scrubber_clean": sigkill_summary["all_scrubber_clean"],
        "all_projection_equivalent": sigkill_summary["all_projection_equivalent"],
    },
    "migration_benchmark": mig_summary,
    "slo_gates": slo_gates,
    "artifacts": {
        "consolidated_report": str(log_dir / "scale_benchmark_report.json"),
        "source_before": str(log_dir / "source_before.json"),
        "source_after": str(log_dir / "source_after.json"),
        "scale_million_report": str(log_dir / "scale_million_report.json"),
        "scale_timeseries_jsonl": str(log_dir / "scale_timeseries.jsonl"),
        "sigkill_campaign_jsonl": str(log_dir / "sigkill_campaign.jsonl"),
        "sigkill_attempts": str(log_dir / "sigkill_campaign_attempts.jsonl"),
        "migration_attempts": str(log_dir / "migration_speedup_attempts.jsonl"),
        "migration_speedup_jsonl": str(log_dir / "migration_speedup.jsonl"),
        "migration_orient_jsonl": str(log_dir / "migration_orient.jsonl"),
    },
}

out_path = log_dir / "scale_benchmark_report.json"
try:
    content = json.dumps(consolidated, indent=2, allow_nan=False) + "\n"
    with out_path.open("x", encoding="utf-8") as output:
        output.write(content)
except (OSError, ValueError, RecursionError) as exc:
    sys.exit(f"[QL-SCALE-001] Cannot publish report ({type(exc).__name__})")
print(f"[QL-SCALE-001] Wrote consolidated report: {out_path} (status={consolidated['status']}, sigkill_cuts={total_sigkill_cuts})")

if not all_slos_pass:
    failed = [k for k, v in slo_gates.items() if not v]
    print(f"[QL-SCALE-001] FAILED SLO gates: {failed}", file=sys.stderr)
    sys.exit(1)
PYEOF
then
  reader_status=0
else
  reader_status=$?
fi
if ((producer_status)); then
  exit "$producer_status"
fi
exit "$reader_status"
