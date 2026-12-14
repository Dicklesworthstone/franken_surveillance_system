#!/usr/bin/env python3
"""Check that a proof qualifies only the execution that produced it (GRAPH-INV-008)."""

import json

import graph_anchor
from graph_absence import DIGEST, ROOT, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios

FILES = (*graph_anchor.FILES, "scripts/e2e/graph_witness.py",
         "crates/fss-graph-algorithms/tests/graph_witness.rs")
FIELDS = {
    **graph_anchor.FIELDS,
    "invariant": {"const": "GRAPH-INV-008"},
    "scenario": {"const": "committed_witness_replay"},
    "outcome": {"const": "witnessed"},
    "missingProof": {"const": "advisory_only"},
    "mutationsRejected": {"const": 12},
    "reopenedPublication": {"const": 1},
    "reopenedProof": DIGEST,
    "repair": {"const": "reacquire_authorized_view_and_rerun_query"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def replay():
    source = inputs(FILES, ("fss-ledger",))
    # The first execution validates the ledger, independent reachability oracle,
    # registry and budgets. Join a separate run by proof identity as well as seed.
    rows = [parse_strict_json(line) for line in graph_anchor.replay().decode().splitlines()]
    checks = run_scenarios("graph_anchor", "CARRY ")
    validator = InstanceValidator(ROOT / "schemas")
    for row, check in zip(rows, checks, strict=True):
        if set(check) != {"seed", "proof", "mutationsRejected", "reopenedPublication", "reopenedProof"}:
            raise ValueError("incomplete witness replay")
        if any(row[key] != check[key] for key in ("seed", "proof")):
            raise ValueError("execution and semantic replay disagree")
        row.update(check)
        row.update(inputs=source, invariant="GRAPH-INV-008", scenario="committed_witness_replay",
                   outcome="witnessed", missingProof="advisory_only",
                   repair="reacquire_authorized_view_and_rerun_query")
        validator.validate(ROW, row, "graph_witness.json")
        if (row["publication"] == row["reopenedPublication"]) != (row["proof"] == row["reopenedProof"]):
            raise ValueError("witness lost publication identity")
        witness = row["algorithm"]
        if witness["errorBound"] is not None or set(witness["budgetConsumed"]) != {"operations", "output_entries"}:
            raise ValueError("unexpected bound or charge")
    if source != inputs(FILES, ("fss-ledger",)):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-008", "12 committed executions and 144 rejected substitutions")
