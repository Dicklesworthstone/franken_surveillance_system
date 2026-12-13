#!/usr/bin/env python3
"""Replay GRAPH-INV-001 on committed temporal records, including journal reopen."""

import json

from graph_absence import (
    DIGEST, ROOT, SOURCE, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios,
)

FILES = ("scripts/e2e/graph_anchor.py", "crates/fss-graph-algorithms/tests/graph_anchor.rs",
         "crates/fss-graph-algorithms/tests/common/temporal_snapshot.rs")
FIELDS = {
    **dict.fromkeys(("basis", "batch", "history", "record", "projection", "proof", "inputs"), DIGEST),
    **dict.fromkeys(("publication", "authorityGeneration", "privacyEpoch", "sequence", "operationsLimit",
                     "outputLimit", "intervalCap"), {"type": "integer", "minimum": 1}),
    "seed": {"type": "integer", "minimum": 0, "maximum": 11},
    "asOfNs": {"const": 15}, "validThroughNs": {"const": 20},
    "invariant": {"const": "GRAPH-INV-001"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "scenario": {"const": "temporal_journal_reopen"},
    "refusal": {"const": "ERR-GRAPH-SNAPSHOT-AUTHORITY-001"},
    "effectAuthority": {"const": False},
    "coverage": {"const": "uncertified"},
    "cleanup": {"const": "journal_removed"},
    "repair": {"const": "reacquire_head_and_republish_committed_schedule"},
    "expires": {"const": "head_basis_scope_publication_or_validity_change"},
    "algorithm": {"$ref": "graph_algorithm_witness.v1.json"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def replay():
    source = inputs(FILES, ("fss-ledger",))
    algorithms = parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())["algorithms"]
    registered, = (entry for entry in algorithms if entry["id"] == "ALG-TREACH-001")
    validator = InstanceValidator(ROOT / "schemas")
    rows = run_scenarios("graph_anchor", "ANCHOR ")
    if len(rows) != 12:
        raise ValueError("incomplete temporal history")
    for sequence, row in enumerate(rows, start=1):
        row.update(inputs=source, invariant="GRAPH-INV-001", sourceDigest="sha256:" + SOURCE,
                   scenario="temporal_journal_reopen", effectAuthority=False, coverage="uncertified",
                   cleanup="journal_removed", repair="reacquire_head_and_republish_committed_schedule",
                   expires="head_basis_scope_publication_or_validity_change")
        validator.validate(ROW, row, "graph_anchor.json")
        w = row["algorithm"]
        anchor = w["anchor"]
        if (row["sequence"] != sequence or row["publication"] != sequence or row["seed"] != sequence - 1
                or anchor["capsuleSequence"] != sequence or anchor["privacyEpoch"] != row["privacyEpoch"]
                or w["projectionId"] != f"G_time:{row['projection']}:view-{sequence}"
                or w["algorithmId"] != registered["id"] or w["stopReason"] != "completed"
                or any(w[k] != registered[k] for k in ("implementationId", "policyId", "exactness"))):
            raise ValueError("stale or mixed temporal witness")
        cost = w["budgetConsumed"]
        if (cost["operations"] != sum(w["dominantOperationCounts"].values())
                or cost["operations"] > row["operationsLimit"]
                or cost["output_entries"] > min(row["outputLimit"], w["nodeCount"] * (1 + row["intervalCap"]))):
            raise ValueError("inconsistent temporal work")
    if any(len({r[key] for r in rows}) != len(rows) for key in ("batch", "history", "projection", "proof")):
        raise ValueError("reused temporal generation")
    if source != inputs(FILES, ("fss-ledger",)):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-001", "12 journal transitions against replay and the integer oracle")
