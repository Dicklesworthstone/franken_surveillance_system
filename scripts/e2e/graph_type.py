#!/usr/bin/env python3
"""Replay GRAPH-INV-002 on every labeled simple undirected four-node topology."""

import json

from graph_absence import (
    DIGEST, ROOT, SOURCE, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios,
)

FILES = ("scripts/e2e/graph_type.py", "crates/fss-graph-algorithms/tests/graph_type.rs",
         "crates/fss-graph-algorithms/tests/common/temporal_snapshot.rs")
FIELDS = {
    **dict.fromkeys(("basis", "batch", "history", "projection", "proof", "inputs"), DIGEST),
    **dict.fromkeys(("publication", "operationsLimit", "outputLimit"), {"type": "integer", "minimum": 1}),
    "authorityGeneration": {"const": 7},
    "seed": {"type": "integer", "minimum": 0, "maximum": 63},
    "bridges": {"type": "integer", "minimum": 0, "maximum": 3},
    "cutVertices": {"type": "integer", "minimum": 0, "maximum": 2},
    "invariant": {"const": "GRAPH-INV-002"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "scenario": {"const": "simple_undirected_deletion_oracle"},
    "effectAuthority": {"const": False},
    "coverage": {"const": "uncertified"},
    "cleanup": {"const": "journal_removed"},
    "repair": {"const": "select_compatible_projection_and_algorithm"},
    "expires": {"const": "topology_policy_scope_or_publication_change"},
    "algorithm": {"$ref": "graph_algorithm_witness.v1.json"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def replay():
    source = inputs(FILES, ("fss-ledger",))
    algorithms = parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())["algorithms"]
    registered, = (entry for entry in algorithms if entry["id"] == "ALG-BRIDGE-001")
    validator = InstanceValidator(ROOT / "schemas")
    rows = run_scenarios("graph_type", "SHAPE ")
    if len(rows) != 64:
        raise ValueError("incomplete topology matrix")
    for mask, row in enumerate(rows):
        row.update(inputs=source, invariant="GRAPH-INV-002", sourceDigest="sha256:" + SOURCE,
                   scenario="simple_undirected_deletion_oracle", effectAuthority=False,
                   coverage="uncertified", cleanup="journal_removed",
                   repair="select_compatible_projection_and_algorithm",
                   expires="topology_policy_scope_or_publication_change")
        validator.validate(ROW, row, "graph_type.json")
        w = row["algorithm"]
        m = mask.bit_count()
        if (row["seed"] != mask or row["publication"] != mask + 1 or w["nodeCount"] != 4
                or w["edgeCount"] != m or w["anchor"]["capsuleSequence"] != mask + 1
                or w["projectionId"] != f"G_sensor:{row['projection']}:view-{mask + 1}"
                or w["algorithmId"] != registered["id"] or w["stopReason"] != "completed"
                or any(w[k] != registered[k] for k in ("implementationId", "policyId", "exactness"))):
            raise ValueError("wrong topology or registered bridge contract")
        work = w["dominantOperationCounts"]
        cost = w["budgetConsumed"]
        if (work["dfs_node_visits"] != 4 or work["adjacency_scans"] != 2 * m
                or cost["operations"] != 4 + 2 * m or cost["operations"] > row["operationsLimit"]
                or row["bridges"] > m or cost["output_entries"] > row["outputLimit"]):
            raise ValueError("bridge counters outside the declared bound")
    if any(len({r[key] for r in rows}) != 64 for key in ("batch", "history", "projection", "proof")):
        raise ValueError("reused graph witness")
    if source != inputs(FILES, ("fss-ledger",)):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-002", "64 topologies against the deletion oracle")
