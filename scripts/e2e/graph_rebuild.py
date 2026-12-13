#!/usr/bin/env python3
"""Replay GRAPH-INV-007 and compare every signed record to a separate incidence model."""

from collections import Counter
import json
import re

from graph_absence import (
    DIGEST, ROOT, SOURCE, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios,
)

FILES = ("scripts/e2e/graph_rebuild.py", "crates/fss-projection-store/tests/graph_rebuild.rs",
         "crates/fss-graph-algorithms/tests/common/temporal_snapshot.rs")
CRATES = ("fss-ledger", "fss-projection-store")
RECORD = {"type": "object", "required": ["key", "weight"], "additionalProperties": False,
          "properties": {"key": {"type": "string", "minLength": 1}, "weight": {"type": "integer"}}}
FIELDS = {
    **dict.fromkeys(("basis", "batch", "history", "generationDigest", "graph", "watermark",
                     "proof", "inputs"), DIGEST),
    **dict.fromkeys(("edgesChecked", "payloadBytes", "remainingBatches"), {"type": "integer", "minimum": 0}),
    "seed": {"type": "integer", "minimum": 0, "maximum": 19},
    "publication": {"type": "integer", "minimum": 1},
    "authorityGeneration": {"const": 7},
    "batchBytes": {"type": "integer", "minimum": 1},
    "batchLimit": {"const": 1_000_000},
    "payloadLimit": {"const": 32_768},
    "edgeLimit": {"const": 64},
    "workLimit": {"const": 100_000},
    "outputLimit": {"const": 10_000},
    "records": {"type": "array", "items": RECORD},
    "invariant": {"const": "GRAPH-INV-007"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "scenario": {"const": "durable_incidence_replay"},
    "outcome": {"enum": ["verified_prefix", "verified_head"]},
    "effectAuthority": {"const": False},
    "coverage": {"const": "uncertified"},
    "cleanup": {"const": "journal_removed"},
    "repair": {"const": "reconcile_owner_and_rebuild_from_verified_genesis"},
    "expires": {"const": "head_basis_scope_or_generation_change"},
    "algorithm": {"$ref": "graph_algorithm_witness.v1.json"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def model(seed):
    """Build the entire expected state directly, without applying the observed changes."""
    mask = min(seed, 15)
    arcs = {("r", f"s{i // 2}", f"t{i % 2}"): i + 1 for i in range(4) if mask & (1 << i)}
    if seed >= 16:
        arcs["a:b", "c", "a:b:c"] = 2
        arcs["a", "b:c", "a:b:c"] = -2
    if seed >= 17:
        suffix = "a" if seed == 17 else "b"
        for kind in ("sensor", "zone"):
            arcs[f"event_{kind}", "event:one", f"{kind}:{suffix}"] = 1
    values = Counter()
    for (relation, source, target), weight in arcs.items():
        tail = f"src:{len(relation.encode())}:{relation}{source}"
        head = f"dst:{target}"
        values[f"arc:{len(tail.encode())}:{tail}{head}"] += weight
        values[f"node:{tail}"] += weight
        values[f"node:{head}"] += weight
        values[f"out_deg:{tail}"] += weight
    nodes = sum(key.startswith("node:") and weight != 0 for key, weight in values.items())
    return values, nodes, len(arcs)


def check(row, seed, registered):
    state, nodes, edges = model(seed)
    before, old_nodes, old_edges = model(max(seed - 1, 0))
    state.subtract(before)  # Counter subtraction with '-' would discard retractions.
    changes = [{"key": k, "weight": n} for k, n in sorted(state.items()) if n]
    if row["records"] != changes:
        raise ValueError(f"signed changes differ from the full incidence model at seed {seed}")
    if (row["seed"] != seed or row["publication"] != seed + 1 or row["remainingBatches"] != 19 - seed
            or row["edgesChecked"] != edges or (row["payloadBytes"] == 0) != (seed == 19)):
        raise ValueError("wrong high-water mark, payload accounting or export")
    witness = row["algorithm"]
    anchor = witness["anchor"]
    if (witness["algorithmId"] != registered["id"] or witness["stopReason"] != "completed"
            or witness["exactness"] != "exact" or witness["errorBound"] is not None
            or witness["nodeCount"] != max(nodes, old_nodes) or witness["edgeCount"] != max(edges, old_edges)
            or anchor["capsuleSequence"] != seed + 1 or anchor["deploymentId"] != "site:graph-time"
            or any(anchor[k] != 1 for k in ("schemaEpoch", "policyEpoch", "privacyEpoch"))
            or not re.fullmatch(r"G_evidence:sha256:[0-9a-f]{64}", witness["projectionId"])
            or any(witness[k] != registered[k] for k in ("implementationId", "policyId", "exactness"))):
        raise ValueError("wrong anchor, graph shape or algorithm identity")
    cost = witness["budgetConsumed"]
    if (cost["operations"] != sum(witness["dominantOperationCounts"].values())
            or cost["operations"] > row["workLimit"] or cost["output_entries"] != len(changes)
            or len(changes) > row["outputLimit"] or edges > row["edgeLimit"]
            or row["batchBytes"] > row["batchLimit"] or row["payloadBytes"] > row["payloadLimit"]):
        raise ValueError("inconsistent cost or exceeded replay limit")


def replay():
    source = inputs(FILES, CRATES)
    registry = parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())
    registered, = (r for r in registry["algorithms"] if r["id"] == "ALG-ZSET-001")
    validator = InstanceValidator(ROOT / "schemas")
    rows = run_scenarios("graph_rebuild", "REBUILD ", "fss-projection-store")
    if len(rows) != 20:
        raise ValueError("incomplete rebuild matrix")
    for seed, row in enumerate(rows):
        row.update(inputs=source, invariant="GRAPH-INV-007", sourceDigest="sha256:" + SOURCE,
                   scenario="durable_incidence_replay", effectAuthority=False,
                   coverage="uncertified", cleanup="journal_removed",
                   outcome="verified_head" if seed == 19 else "verified_prefix",
                   repair="reconcile_owner_and_rebuild_from_verified_genesis",
                   expires="head_basis_scope_or_generation_change")
        validator.validate(ROW, row, "graph_rebuild.json")
        check(row, seed, registered)
    if (any(len({r[k] for r in rows}) != 20 for k in ("batch", "history", "watermark", "proof"))
            or len({r["algorithm"]["projectionId"] for r in rows}) != 20
            or len({r["graph"] for r in rows}) != 19 or rows[-1]["graph"] != rows[-2]["graph"]
            or any(len({r[k] for r in rows}) != 1 for k in ("generationDigest", "basis"))):
        raise ValueError("inconsistent generations, replay roots or no-op publication")
    if source != inputs(FILES, CRATES):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-007", "20 durable prefixes against full rebuilds")
