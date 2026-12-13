#!/usr/bin/env python3
"""Replay GRAPH-INV-003 over all two-by-two assignment domains and both non-assignment policies."""

import json
from itertools import product

from graph_absence import (
    DIGEST, ROOT, SOURCE, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios,
)

FILES = ("scripts/e2e/graph_choices.py", "crates/fss-graph-algorithms/tests/graph_choices.rs",
         "crates/fss-graph-algorithms/tests/common/temporal_snapshot.rs")
FIELDS = {
    **dict.fromkeys(("basis", "batch", "history", "projection", "proof", "prefixProof", "inputs"), DIGEST),
    **dict.fromkeys(("publication", "operationsLimit", "prefixOperationsLimit"), {"type": "integer", "minimum": 1}),
    "seed": {"type": "integer", "minimum": 0, "maximum": 31},
    "authorityGeneration": {"const": 7},
    "mode": {"enum": ["maximum_cardinality", "zero_prices"]},
    "tied": {"type": "boolean"},
    "count": {"type": "integer", "minimum": 1, "maximum": 7},
    "outputLimit": {"const": 4},
    "prefixOutputLimit": {"const": 32},
    "invariant": {"const": "GRAPH-INV-003"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "scenario": {"const": "committed_assignment_order"},
    "effectAuthority": {"const": False},
    "coverage": {"const": "uncertified"},
    "cleanup": {"const": "journal_removed"},
    "repair": {"const": "reacquire_current_authorized_assignment"},
    "expires": {"const": "head_basis_scope_validity_or_publication_change"},
    "best": {"$ref": "graph_algorithm_witness.v1.json"},
    "prefix": {"$ref": "graph_algorithm_witness.v1.json"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def check(row, seed, algorithms):
    mask = seed & 15
    edges = mask.bit_count()
    # 2 means unmatched and sorts last. With zero prices a lexicographic
    # winner can leave more items unmatched than a maximum matching.
    choices = [
        pair for pair in product(range(3), repeat=2)
        if (pair[0] != pair[1] or pair[0] == 2)
        and all(col == 2 or mask & (1 << (2 * i + col)) for i, col in enumerate(pair))
    ]
    count = len(choices)
    missed = min(pair.count(2) for pair in choices)
    winners = choices if seed >= 16 else [pair for pair in choices if pair.count(2) == missed]
    if (row["seed"] != seed or row["publication"] != seed + 1 or row["count"] != count
            or row["mode"] != ("zero_prices" if seed >= 16 else "maximum_cardinality")
            or row["tied"] != (len(winners) > 1) or row["best"]["anchor"] != row["prefix"]["anchor"]):
        raise ValueError("wrong assignment domain, tie or anchor")
    for key, identity, limit, entries in (
        ("best", "ALG-MATCH-001", row["operationsLimit"], 2 + winners[0].count(2)),
        ("prefix", "ALG-MULTIMATCH-001", row["prefixOperationsLimit"], sum(2 + p.count(2) for p in choices)),
    ):
        w = row[key]
        contract = algorithms[identity]
        if (w["algorithmId"] != identity or w["stopReason"] != "completed"
                or w["nodeCount"] != 4 or w["edgeCount"] != edges
                or w["anchor"]["capsuleSequence"] != seed + 1
                or w["projectionId"] != f"G_assoc:{row['projection']}:view-{seed + 1}"
                or any(w[k] != contract[k] for k in ("implementationId", "policyId", "exactness"))
                or not w["policyId"].endswith(contract["tieBreakPolicyId"])):
            raise ValueError("wrong assignment witness or registered policy")
        work = w["dominantOperationCounts"]
        cost = w["budgetConsumed"]
        if (cost["operations"] != sum(work.values()) or cost["operations"] > limit
                or cost["output_entries"] != entries or not 1 <= work["solves"] <= (1 if key == "best" else 33)):
            raise ValueError("assignment work or output outside the declared bound")


def replay():
    source = inputs(FILES, ("fss-ledger",))
    algorithms = {entry["id"]: entry for entry in
                  parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())["algorithms"]}
    validator = InstanceValidator(ROOT / "schemas")
    rows = run_scenarios("graph_choices", "CHOICE ")
    if len(rows) != 32:
        raise ValueError("incomplete assignment matrix")
    for seed, row in enumerate(rows):
        row.update(inputs=source, invariant="GRAPH-INV-003", sourceDigest="sha256:" + SOURCE,
                   scenario="committed_assignment_order", effectAuthority=False,
                   coverage="uncertified", cleanup="journal_removed",
                   repair="reacquire_current_authorized_assignment",
                   expires="head_basis_scope_validity_or_publication_change")
        validator.validate(ROW, row, "graph_choices.json")
        check(row, seed, algorithms)
    if any(len({r[key] for r in rows}) != 32 for key in ("batch", "history", "projection", "proof", "prefixProof")):
        raise ValueError("reused assignment witness")
    if source != inputs(FILES, ("fss-ledger",)):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-003", "32 committed domains against exhaustive assignment order")
