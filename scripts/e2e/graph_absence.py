#!/usr/bin/env python3
"""Produce or replay the deterministic GRAPH-INV-005 snapshot decision matrix offline."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from json_instance_validate import InstanceValidator, parse_strict_json

SPEC = "GRAPH_ANALYTICS_AND_SENSOR_MESH.md"
SOURCE = "5d81ca5d02e107ed30cd46a8e483af65e2033883587ee0f64bc450f3c11051ef"
GRAPHS = ("G_phys", "H_vis", "G_assoc", "G_evidence")
REPAIR = {
    "match": "inspect_projected_candidate",
    "negative": "revalidate_before_reuse",
    "missing": "obtain_exact_coverage",
    "sampled": "request_exhaustive_search",
    "approximate": "request_exhaustive_search",
    "exhausted": "retry_with_sufficient_budget",
    "stale": "reacquire_snapshot_and_coverage",
}
DIGEST = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
FIELDS = {
    **dict.fromkeys(("basis", "history", "stateRoot", "projection", "coverage"), DIGEST),
    **dict.fromkeys(("sequence", "ledgerEpoch", "adapterEpoch", "schemaEpoch", "policyEpoch",
                     "privacyEpoch", "authorityGeneration", "publication", "nodes", "edges",
                     "operationsLimit", "outputLimit", "reserved"), {"type": "integer", "minimum": 0}),
    "site": {"const": "site:graph-absence"},
    "predicate": {"type": "string", "pattern": "^absent:sha256:[0-9a-f]{64}$"},
    "universe": {"enum": list(GRAPHS)},
    "scenario": {"enum": list(REPAIR)},
    "outcome": {"enum": ["Match", "CertifiedAbsence", "UncertifiedAbsence"]},
    "proof": {"anyOf": [DIGEST, {"type": "null"}]},
    "algorithm": {"anyOf": [{"$ref": "graph_algorithm_witness.v1.json"}, {"type": "null"}]},
    "invariant": {"const": "GRAPH-INV-005"},
    "sourceDigest": {"const": "sha256:" + SOURCE},
    "inputs": DIGEST,
    "seed": {"const": 0},
    "effectAuthority": {"const": False},
    "cleanup": {"const": "in_memory_fixture_dropped"},
    "expires": {"const": "basis_scope_coverage_or_publication_change"},
    "repair": {"enum": sorted(set(REPAIR.values()))},
}
ROW = {"type": "object", "required": list(FIELDS), "properties": FIELDS, "additionalProperties": False}


def inputs():
    for source in (ROOT / SPEC, ROOT / "docs" / SPEC):
        if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE:
            raise ValueError(f"normative source drift in {source.name}")
    files = [
        "Cargo.lock", "Cargo.toml", "rust-toolchain.toml", "architecture/graph_algorithms.json",
        "registries/DIGEST_DOMAINS.md", "scripts/e2e/graph_absence.py", "scripts/json_instance_validate.py",
        "schemas/graph_algorithm_witness.v1.json", "schemas/evidence_anchor.v1.json",
        "crates/fss-graph-algorithms/tests/graph_absence.rs",
    ]
    for name in ("fss-core", "fss-graph-algorithms"):
        crate = ROOT / "crates" / name
        files.append(f"crates/{name}/Cargo.toml")
        files.extend(str(path.relative_to(ROOT)) for path in (crate / "src").rglob("*.rs"))
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + hashlib.sha256((ROOT / name).read_bytes()).digest())
    return "sha256:" + digest.hexdigest()


def check(row, registry):
    graph = row["universe"]
    scenario = row["scenario"]
    expected = {"match": "Match", "negative": "CertifiedAbsence"}.get(scenario, "UncertifiedAbsence")
    if row["outcome"] != expected:
        raise ValueError("incorrect graph decision")
    witness = row["algorithm"]
    completed = scenario in ("match", "negative", "missing")
    if completed != (witness is not None) or completed != (row["proof"] is not None):
        raise ValueError("incomplete or spurious search proof")
    if completed:
        registered = registry["ALG-SP-001" if graph == "G_phys" else "ALG-FACTOR-001"]
        anchor = witness["anchor"]
        if (witness["algorithmId"] != registered["id"] or witness["exactness"] != "exact"
                or witness["projectionId"] != graph or witness["stopReason"] != "completed"
                or any(witness[k] != registered[k] for k in ("policyId", "implementationId"))
                or anchor["authorityRoot"] != row["stateRoot"] or anchor["capsuleSequence"] != row["sequence"]
                or anchor["privacyEpoch"] != row["privacyEpoch"] or anchor["policyEpoch"] != row["policyEpoch"]):
            raise ValueError("algorithm, policy or anchor drift")
        cost = witness["budgetConsumed"]
        if (row["reserved"] + cost["operations"] > row["operationsLimit"]
                or cost["output_entries"] > row["outputLimit"]):
            raise ValueError("work exceeds admitted budget")


def replay():
    source = inputs()
    registry = {entry["id"]: entry for entry in
                parse_strict_json((ROOT / "architecture/graph_algorithms.json").read_text())["algorithms"]}
    cmd = ["cargo", "test", "--locked", "--offline", "-p", "fss-graph-algorithms",
           "--test", "graph_absence", "--", "--test-threads=1", "--nocapture"]
    run = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=900)
    if run.returncode:
        sys.stderr.write((run.stderr + run.stdout)[-8192:])
        raise SystemExit(run.returncode)
    validator = InstanceValidator(ROOT / "schemas")
    records = []
    for line in run.stdout.splitlines():
        if "INV5 " not in line:
            continue
        row = parse_strict_json(line.partition("INV5 ")[2])
        row.update(invariant="GRAPH-INV-005", sourceDigest="sha256:" + SOURCE, inputs=source, seed=0,
                   effectAuthority=False, cleanup="in_memory_fixture_dropped",
                   expires="basis_scope_coverage_or_publication_change", repair=REPAIR[row["scenario"]])
        validator.validate(ROW, row, "graph_absence.json")
        check(row, registry)
        records.append(row)
    if [(r["universe"], r["scenario"]) for r in records] != [(g, s) for g in GRAPHS for s in REPAIR]:
        raise ValueError("incomplete, duplicated or reordered scenario matrix")
    if inputs() != source:
        raise ValueError("inputs changed during replay")
    return b"".join((json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n").encode() for r in records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="rebuild and compare all retained JSONL bytes")
    proof = parser.parse_args().verify
    if proof is None:
        sys.stdout.buffer.write(replay())
        return
    if proof.is_symlink() or not proof.is_file() or proof.stat().st_size > 256 * 1024:
        raise SystemExit("refused missing, linked or oversized proof")
    with proof.open("rb") as stream:
        retained = stream.read(256 * 1024 + 1)
    if retained != replay():
        raise SystemExit("GRAPH-INV-005 proof differs from current replay")
    print("GRAPH-INV-005 verified 28 ordered decisions over four registered projections")


if __name__ == "__main__":
    main()
