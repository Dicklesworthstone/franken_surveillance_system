"""Independent QL-SCALE-001 gate arithmetic for the storage workload."""

from scripts.scale_orientation import digest, fields, require, sha, u64


def distribution(stats, ns, n):
    require(type(ns) is list and len(ns) == n)
    for sample in ns:
        u64(sample)
        require(sample > 0)
    ordered = sorted(ns)
    quantiles = {p: ordered[(n * p + 99) // 100 - 1] for p in (50, 95, 99)}
    fields(stats, samples=n, max_us=ordered[-1] // 1000,
           **{f"p{p}_us": measurement // 1000 for p, measurement in quantiles.items()})
    return quantiles


def verify_restarts(series, restarts, lines):
    """Compare each post-open result to its pre-handoff head and replay the gates."""
    require(len(series) == 5 and len(restarts) == len(lines) == 25)
    seen = set()
    gates = {}
    for i, row in enumerate(series):
        fields(row, orient_work="snapshot_latest_orient_summary_counters")
        orient = distribution(row["orient"], row["orient_ns"], 200)
        query = distribution(row["query"], row["query_ns"], 200)
        group = slice(i * 5, i * 5 + 5)
        control = row["restarts"]
        fields(control, samples_digest=sha(b"".join(lines[group])))
        head = control["head"]
        fields(head, sequence=row["waves"])
        u64(head["epoch_id"])
        require(head["epoch_id"] <= (row["waves"] - 1))
        for key in ("checkpoint_bytes", "snapshot_bytes", "epoch_offset"):
            u64(head[key])
            require(head[key] > 0)
        for key in ("authority_root", "history_root", "head_batch", "state_digest"):
            d = head[key]
            require(any(digest(d)[1:]) and d not in seen)
            seen.add(d)
        samples = {"merkle": [], "mvcc": [], "total": []}
        for j, sample in enumerate(restarts[group], 1):
            fields(sample, schema="fss.scale_restart.v1", commits=row["commits"], ordinal=j,
                   recovery="loaded_current", tail_batches=0, catch_up=0, wal_frames=0,
                   quarantines=0)
            # Structural equality in Python would equate 1 with both True and 1.0.
            fields(sample["head"], **head)
            require(len(sample["head"]) == len(head))
            for kind, values in samples.items():
                value = sample[kind + "_ns"]
                u64(value)
                values.append(value)
            require(sample["total_ns"] >= sample["merkle_ns"] + sample["mvcc_ns"])
        cold = {kind: distribution(row["cold_open_" + kind], values, 5)
                for kind, values in samples.items()}
        # All milestones must replay. The service budgets apply at the last one.
        gates = {
            "orient_p99_lt_10ms": orient[99] < 10_000_000,
            "query_p99_lt_5ms": query[99] < 5_000_000,
            "cold_open_mvcc_lt_15ms": cold["mvcc"][95] < 15_000_000,
            "cold_open_merkle_lt_15ms": cold["merkle"][95] < 15_000_000,
        }
    return gates
