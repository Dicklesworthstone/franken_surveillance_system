"""Cross-check RC-T28's retained witnesses without logging any frame or model inputs."""

import hashlib
import json
import os
import re
from itertools import zip_longest
from pathlib import Path


CASES = (
    "continuous_540_tick_multi_camera_soak_osd_holds_gap_and_telemetry",
    "four_frame_replay_stops_before_protected_records_exceed_the_disk_bound",
    "identical_soak_frame_is_one_vote_even_across_distinct_networks",
)
FILES = ("batches.txt", "opportunities.jsonl", "deterministic_soak.jsonl",
         "deterministic_soak_receipt.json", "pressure.json", "pressure.jsonl")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def samples(data, count, batches=None):
    rows = [json.loads(line) for line in data.splitlines()]
    check(len(rows) == count, "missing tick evidence")
    for t, row in enumerate(rows, 1):
        expected = dict(
            tick=t, frames=2 if 250 <= t < 260 else 3, shed=0, losses=int(t == 250),
            gaps=int(t >= 250), connections_completed=int(t == 260), sensor_gap=250 <= t <= 260,
            held_preserved=2 if t >= 12 else 0, false_osd_alerts=0,
            osd=t % 10 == 0 and t not in (90, 110, 250, 260, 420),
            decisions=int(t in (90, 110, 420)), corroborated_events=int(t >= 110) + int(t >= 420),
        )
        check(expected.items() <= row.items() and 0 < row["disk_bytes"] <= 327680,
              f"wrong coverage, custody or outcome at tick {t}")
        if batches is not None:
            n = row["commits"]
            check(0 < n <= len(batches) and row["history_root"] == batches[n-1][2],
                  f"wrong history at tick {t}")
    return rows


def verify(files, generation):
    history = [line.split() for line in files["batches.txt"].decode().splitlines()]
    for n, (sequence, batch, root) in enumerate(history, 1):
        check(sequence == str(n) and DIGEST.fullmatch(batch) and DIGEST.fullmatch(root),
              f"invalid batch {n}")
    r = json.loads(files["deterministic_soak_receipt.json"])
    expected = dict(
        ticks_executed=540, verdict="pass", active_tasks=0, leaked_obligations=0,
        verified_batches=len(history), head_commit_sequence=len(history), ring_cap_bytes=262144,
        disk_bound_bytes=327680, held_closures_preserved=2, held_digests_verified_post_shutdown=2,
        shared_wifi_held_events=1, corroborated_events=2, false_osd_alerts=0,
        wyze51_drop_gap_verified=True, wyze51_gen2_recovery_verified=True,
    )
    check(expected.items() <= r.items() and len(history) > 100 and r["evicted_gop_windows"] >= 20,
          "incomplete final receipt")
    rows = samples(files["deterministic_soak.jsonl"], 540, history)
    check(r["peak_disk_bytes"] == max(row["disk_bytes"] for row in rows)
          and 0 < r["final_disk_bytes"] <= 327680 and 0 <= r["max_ipc_corroboration_ms"] < 500
          and all(0 <= r[f"orient_{period}_p99_us"] < 10000 for period in ("early", "mid", "late")),
          "resource limit or peak mismatch")
    events = [json.loads(line) for line in files["opportunities.jsonl"].splitlines()]
    check([e["tick"] for e in events] == [90, 110, 420], "missing opportunity")
    for n, event in enumerate(events, 1):
        a, b = event["inputs"]
        d = event["decision"]
        check(event["activity_generation"] == generation and DIGEST.fullmatch(event["calibration"])
              and a["source"] != b["source"] and d["sequence"] == n
              and [a["generation"], b["generation"]] == [2 if n == 3 else 1, 1]
              and all(DIGEST.fullmatch(i[key]) for i in (a, b)
                      for key in ("source", "model_receipt", "cascade_receipt", "clock")),
              f"wrong witness {n}")
        shared = set(a["domains"]).intersection(b["domains"])
        if n == 1:
            check(shared == set(d["shared_domains"]) == {"wifi:home-2g"}
                  and d["outcome"] == "shared_failure_domain_held" and d["supporting_clusters"] == 1
                  and d["requires_operator_confirmation"], "shared pair was not held")
        else:
            check(not shared and d["outcome"] == "corroborated" and d["supporting_clusters"] == 2
                  and d["alert_eligible"], "missing independent support")
    p = json.loads(files["pressure.json"])
    check(p["blocked"] == "ERR-STORAGE-QUOTA-PINNED-001" and p["logical"] < 262144 <= p["floor"]
          and p["holds"] == 2 and p["cold_batches"] > 100 and 0 < p["final"] <= 327680
          and 262 <= p["tick"] == p["censored_after"] < 420, "unverified pressure refusal")
    pressure = samples(files["pressure.jsonl"], p["tick"])
    check(p["peak"] == max(row["disk_bytes"] for row in pressure), "wrong pressure peak")
    return dict(receipt=r, pressure=p, opportunities=events, history_root=history[-1][2],
                zero_decision_ticks=sum(row["decisions"] == 0 for row in rows),
                overlay_only_ticks=sum(row["osd"] for row in rows),
                coverage_gap_ticks=[row["tick"] for row in rows if row["sensor_gap"]])


def compare(first, second):
    for name in ("batches.txt", "opportunities.jsonl"):
        pairs = zip_longest(first[name].splitlines(), second[name].splitlines())
        for n, (left, right) in enumerate(pairs, 1):
            check(left == right, f"first difference in {name} at row {n}")


def run(root, stage, tests, basis):
    out = Path(os.environ.get("FSS_RC_SOAK_OUT", root / "records"))
    folder = Path("target/test-logs/daemon-soak")
    first = {}

    def replay(name):
        check(out.is_absolute() and not folder.exists(), "expected fresh evidence path")
        if not first:
            out.mkdir(mode=0o700, parents=True)
        result = tests("fss-daemon", ["--test", "real_camera_replay_and_soak_e2e"], CASES)
        files = {key: (folder / key).read_bytes() for key in FILES}
        check(all(data and b"CANARY" not in data for data in files.values()), "empty or unsafe evidence")
        if first:
            compare(first, files)
            result["first_difference"] = None
        result.update(verify(files, basis["activity_generation"]))
        result["sha256"] = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
        # Keep only verified files. Each run must produce its own complete evidence.
        destination = out / name
        destination.mkdir(mode=0o700)
        for key, data in files.items():
            (destination / key).write_bytes(data)
        folder.rename(root / name)
        first.update(files)
        return result

    stage("soak", lambda: replay("soak"))
    stage("replay", lambda: replay("replay"))
