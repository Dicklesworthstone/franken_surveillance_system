#!/usr/bin/env python3
"""Check GRAPH-INV-006 against the original sensor memberships, including greedy misses."""

import json

from graph_absence import (
    DIGEST, ROOT, SOURCE, InstanceValidator, emit_or_verify, inputs, parse_strict_json, run_scenarios,
)

FILES = ("scripts/e2e/graph_coverage.py", "architecture/set_cover_reference.json",
         "architecture/submodular_coverage_reference.json",
         "crates/fss-graph-algorithms/tests/graph_coverage.rs",
         "crates/fss-graph-algorithms/tests/typed_universes_publication_contract.rs",
         "crates/fss-graph-algorithms/tests/common/temporal_snapshot.rs")
FIELDS = {
    **dict.fromkeys(("basis", "batch", "history", "projection", "proof", "inputs"), DIGEST),
    **dict.fromkeys(("supported", "uncovered", "unsupported"), {"type": "integer", "minimum": 0, "maximum": 63}),
    "selected": {"type": "integer", "minimum": 0, "maximum": 7},
    "seed": {"type": "integer", "minimum": 0, "maximum": 33},
    "publication": {"type": "integer", "minimum": 1},
    "authorityGeneration": {"const": 7},
    "workLimit": {"const": 1000},
    "outputLimit": {"const": 64},
    "outcome": {"enum": ["covered", "uncoverable", "heuristic_incomplete",
                         "full_coverage", "cardinality_limit", "no_affordable_positive_gain"]},
    "invariant": {"const": "GRAPH-INV-006"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "scenario": {"const": "retained_coverage_selection"},
    "effectAuthority": {"const": False},
    "coverage": {"const": "uncertified"},
    "cleanup": {"const": "journal_removed"},
    "repair": {"const": "reacquire_current_authorized_coverage"},
    "expires": {"const": "head_basis_scope_validity_or_publication_change"},
    "algorithm": {"$ref": "graph_algorithm_witness.v1.json"},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def check(row, seed, methods):
    weighted = 16 <= seed < 32 or seed == 33
    if seed < 32:
        sets = [{j for j in range(2) if seed & (1 << (2 * i + j))} for i in range(2)]
        zones, slots = set(range(2)), 1
    else:
        sets = [{0, 1, 2, 3}, {0, 1, 4}, {2, 3, 5}]
        zones, slots = set(range(6)), 2
    unsupported = zones.difference(*sets)
    selected, missing = set(), zones.copy()
    # Equal utilities and prices make both marginal rankings identical.
    # The unit solver refuses infeasible domains before spending a slot.
    if weighted or not unsupported:
        while missing and len(selected) < slots:
            best = max(range(len(sets)), key=lambda i: len(sets[i] & missing))
            if not sets[best] & missing:
                break
            selected.add(best)
            missing -= sets[best]
    if weighted:
        outcome = "full_coverage" if not missing else (
            "cardinality_limit" if len(selected) == slots else "no_affordable_positive_gain")
    else:
        outcome = "uncoverable" if unsupported else ("heuristic_incomplete" if missing else "covered")
    if row["seed"] != seed or row["publication"] != seed + 1 or row["outcome"] != outcome:
        raise ValueError("wrong coverage input or outcome")
    for key, items in (("selected", selected), ("supported", zones - missing),
                       ("uncovered", missing), ("unsupported", unsupported)):
        if row[key] != sum(1 << i for i in items):
            raise ValueError(f"incorrect {key} mask at seed {seed}")
    identity = "ALG-SUBMOD-001" if weighted else "ALG-SETCOVER-001"
    w = row["algorithm"]
    if (w["algorithmId"] != identity or w["stopReason"] != "completed"
            or w["nodeCount"] != len(sets) + len(zones) or w["edgeCount"] != sum(map(len, sets))
            or w["anchor"]["capsuleSequence"] != seed + 1
            or w["projectionId"] != f"H_vis:{row['projection']}:view-{seed + 1}"
            or any(w[k] != methods[identity][k] for k in ("implementationId", "policyId", "exactness"))):
        raise ValueError("wrong coverage witness or registered method")
    entries = (2 if weighted else 1) * len(selected) + len(missing) + len(unsupported) + 2 * len(zones - missing)
    work = w["dominantOperationCounts"]
    cost = w["budgetConsumed"]
    if (cost["work_units"] != sum(work.values()) or cost["work_units"] > row["workLimit"]
            or work["result_checks"] < len(zones) or cost["output_entries"] != entries
            or entries > row["outputLimit"]):
        raise ValueError("coverage verification work or output outside the declared bound")


def replay():
    source = inputs(FILES, ("fss-ledger",))
    registry = parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())
    methods = {entry["id"]: entry for entry in registry["algorithms"]}
    family = parse_strict_json((ROOT / "architecture/set_cover_reference.json").read_text())
    weighted = parse_strict_json((ROOT / "architecture/submodular_coverage_reference.json").read_text())
    if (weighted["algorithmId"] != "ALG-SUBMOD-001"
            or any(weighted[k] != methods["ALG-SUBMOD-001"][k] for k in ("implementationId", "policyId", "exactness"))
            or any(f["authorizedInput"] != "fss.graph.coverage_record.v1"
                   or f["centralRegistryStatus"] != methods[f["algorithmId"]]["status"] for f in (weighted, family))):
        raise ValueError("inconsistent coverage registration")
    if family["algorithmId"] != "ALG-SETCOVER-001" or family["algorithmId"] not in methods:
        raise ValueError("unregistered set cover family")
    methods[family["algorithmId"]] = family["methods"]["greedy"]
    validator = InstanceValidator(ROOT / "schemas")
    rows = run_scenarios("graph_coverage", "SUPPORT ")
    if len(rows) != 34:
        raise ValueError("incomplete coverage matrix")
    for seed, row in enumerate(rows):
        row.update(inputs=source, invariant="GRAPH-INV-006", sourceDigest="sha256:" + SOURCE,
                   scenario="retained_coverage_selection", effectAuthority=False,
                   coverage="uncertified", cleanup="journal_removed",
                   repair="reacquire_current_authorized_coverage",
                   expires="head_basis_scope_validity_or_publication_change")
        validator.validate(ROW, row, "graph_coverage.json")
        check(row, seed, methods)
    if any(len({r[key] for r in rows}) != len(rows) for key in ("batch", "history", "projection", "proof")):
        raise ValueError("reused coverage witness")
    if source != inputs(FILES, ("fss-ledger",)):
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode() for row in rows)


if __name__ == "__main__":
    emit_or_verify(replay, __doc__, "GRAPH-INV-006", "34 committed selections against original support")
