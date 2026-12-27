"""RC-T171 independent checks of deployed-reader timings in QL-SCALE-001."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path

from scripts.json_instance_validate import parse_strict_json


PRINCIPAL = "principal:scale-migration-operator"
SITE = "site:scale-migration-sigkill"
WORK = "read_deployment+orient_deployment+decision_fingerprint"
COUNTS = (
    "batches_migrated", "objects_migrated", "roots_migrated", "events_migrated",
    "holds_migrated", "masks_migrated", "tombstones_migrated",
)
EPOCHS = (
    "ledger_epoch", "commit_sequence", "adapter_registry_epoch",
    "schema_epoch", "policy_epoch", "privacy_epoch",
)


def require(ok):
    if not ok:
        raise ValueError("inconsistent orientation evidence")


def fields(row, **expected):
    require(isinstance(row, dict))
    for key, value in expected.items():
        require(type(row[key]) is type(value) and row[key] == value)


def u64(n):
    require(type(n) is int and 0 <= n < 2**64)
    return n.to_bytes(8, "big")


def text(s):
    body = s.encode("utf-8")
    return u64(len(body)) + body


def digest(d):
    require(type(d) is str and re.fullmatch("sha256:[0-9a-f]{64}", d))
    return b"\x01" + bytes.fromhex(d[7:])


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def anchor(row):
    fields(row, site_lineage=SITE)
    return text(SITE) + b"".join(u64(row[k]) for k in EPOCHS) + digest(row["state_root"])


def request_digest(row):
    """OrientRequest.digest_at for the exact default-budget Brief request."""
    return sha(text("fss.reference_orient_request.v1") + text("AVIEW-002")
               + text(PRINCIPAL) + u64(0) + anchor(row))


def receipt_digest(r):
    """Recompute MigrationEquivalenceReceipt.compute_digest from the retained fields."""
    fields(r, schema="fss.migration_receipt.v1", site_lineage=SITE,
           effects_verified=True, agent_files_verified=1, semantic_equivalence_verified=True,
           events_migrated=24, holds_migrated=4, masks_migrated=8)
    source, target = r["source_v1_anchor"], r["dest_v2_anchor"]
    for point in (source, target):
        fields(point, commit_sequence=r["batches_migrated"])
    require(all(source[k] == target[k] for k in EPOCHS))
    require(target["state_root"] == r["dest_v2_merkle_root"])
    require(source["state_root"] != target["state_root"])
    orphans = r["source_unreferenced_orphans"]
    require(type(orphans) is list and orphans == sorted(set(orphans)))
    require(sha(b"scale-migration-explicit-v1-orphan-bytes") in orphans)
    fields(r, source_unreferenced_orphan_count=len(orphans))
    return sha(b"".join((
        text("fss.canonical.v1"), text("fss.migration.equivalence_receipt.v1"),
        text(r["schema"]), text(SITE), anchor(source), digest(r["source_v1_ledger_root"]),
        anchor(target), digest(r["dest_v2_merkle_root"]), digest(r["dest_v2_history_root"]),
        *(u64(r[k]) for k in COUNTS), u64(len(orphans)), *(digest(d) for d in orphans),
        b"\x01\x01", digest(r["effects_journal_digest"]), u64(1),
        digest(r["projection_state_digest"]), b"\x01",
    )))


def near(value, expected, places):
    require(type(value) in (int, float) and math.isfinite(value))
    require(abs(value - expected) <= 0.500001 * 10**-places)


def diagnostic(summary, metric, ratio, n, baseline):
    row = summary[metric]
    ns = row["samples_ns"]
    require(type(ns) is list and len(ns) == n)
    for sample in ns:
        u64(sample)
        require(sample > 0)
    ordered = sorted(ns)
    total = sum(ns)
    fields(row, total_ns=total, **{
        f"p{p}_ns": ordered[(n * p + 99) // 100 - 1] for p in (50, 95, 99)
    })
    near(row["mean_us"], total / (n * 1000), 2)
    near(summary[ratio], baseline * n / (30 * total), 2)
    return total, row["p99_ns"]


def verify_orientation(summary, rows, input_hash, source_digest):
    """Reject substitutions before distinguishing observed misses from corrupt input."""
    # These are immutable synthetic commitments only. Costs and latencies are
    # measured by each run, never taken from the checked-in control.
    path = Path(__file__).resolve().parents[1] / "tests/fixtures/scale/migration_brief_control.v1.json"
    oracle = parse_strict_json(path.read_text(encoding="utf-8"))
    fields(oracle, schema="fss.migration_brief_control.v1", source_digest=source_digest)
    fields(summary, samples_digest="sha256:" + input_hash, source_digest=source_digest,
           fresh_migration_standing="unknown", timed_standing="verified_empty",
           v1_attention="unreferenced_objects", v2_attention=None,
           v2_mvcc_work="warm_orient_summary_counters",
           v2_cold_work="cold_open_and_orient_summary_counters")
    r = summary["receipt"]
    fields(r, receipt_digest=receipt_digest(r), **{k: summary[k] for k in COUNTS})
    require(r == oracle["receipt"])
    require(r["tombstones_migrated"] >= 2)
    fields(summary, standing_digest=sha(b""), fresh_migration_fingerprint=oracle["fresh_migration_fingerprint"])
    fields(oracle, standing_digest=summary["standing_digest"])
    digest(summary["fresh_migration_fingerprint"])
    require(len(rows) == 60)
    times = {"v1": [], "v2": []}
    costs = {}
    for i, row in enumerate(rows):
        version = ("v1", "v2")[(i // 2 + i % 2) % 2]
        control = summary[version + "_full_orient"]
        point = r["source_v1_anchor" if version == "v1" else "dest_v2_anchor"]
        history = r["source_v1_ledger_root" if version == "v1" else "dest_v2_history_root"]
        fields(row, schema="fss.migration_orient_sample.v1", iteration=i // 2 + 1,
               position=i % 2 + 1, format=version, operation=WORK, events=24,
               view="AVIEW-002", principal=PRINCIPAL, budget_tokens=None,
               request_digest=request_digest(point), receipt_digest=r["receipt_digest"],
               sequence=point["commit_sequence"], state_root=point["state_root"],
               history_root=history, fingerprint=control["fingerprint"])
        digest(row["fingerprint"])
        fields(row, **oracle[version])
        for key in ("files_read", "bytes_read", "elapsed_ns"):
            u64(row[key])
            require(row[key] > 0)
        cost = row["files_read"], row["bytes_read"]
        require(cost == costs.setdefault(version, cost))
        times[version].append(row["elapsed_ns"])
    require(len({summary["fresh_migration_fingerprint"], summary["v1_full_orient"]["fingerprint"],
                 summary["v2_full_orient"]["fingerprint"]}) == 3)
    for version, samples in times.items():
        samples.sort()
        # Nearest rank, without rounding a missed deadline down to a passing microsecond.
        control = summary[version + "_full_orient"]
        fields(control, samples=30, total_ns=sum(samples), p50_ns=samples[14],
               p95_ns=samples[28], p99_ns=samples[29])
        near(control["mean_us"], sum(samples) / 30_000, 2)
    a, b = sum(times["v1"]), sum(times["v2"])
    near(summary["speedup_v2_full_vs_v1"], a / b, 6)
    diagnostic(summary, "v1_decoupled_orient", "speedup_decoupled_vs_v1", 30, a)
    diagnostic(summary, "v2_cold_open_orient", "speedup_v2_cold_vs_v1", 30, a)
    warm, p99 = diagnostic(summary, "v2_mvcc_orient", "speedup_v2_mvcc_vs_v1", 200, a)
    return {
        "full_brief_migration_speedup_gte_5x": a >= 5 * b,
        "full_brief_v2_p99_lt_10ms": times["v2"][-1] < 10_000_000,
        "warm_counter_speedup_gte_5x": a * 200 >= 5 * warm * 30,
        "warm_counter_p99_lt_10ms": p99 < 10_000_000,
    }
