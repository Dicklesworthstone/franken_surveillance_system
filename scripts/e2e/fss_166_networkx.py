#!/usr/bin/env python3
"""Run the FSS-166 laboratory contract. Redirect stdout to retain JSONL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
TEST = "crates/fss-graph-algorithms/tests"
DRIVER = "scripts/e2e/fss_166_networkx.py"
ALG = {"ALG-BRIDGE-001": "G_sensor", "ALG-SCC-001": "G_evidence",
       "ALG-SP-001": "G_object", "ALG-MSD-001": "G_object"}
FIELDS = ("verdict recipe answer oracle_digest state_root projection input output "
          "decision witness operations entries max_operations max_entries peak_working_bytes").split()
CASES = ("empty singleton isolates disconnected path cycle star clique bipartite grid tree "
         "layers condensation barbell lollipop wheel ladder hubs zero_ties private_shortcut").split()
REQUIRED = {f"{family}|{seed}|{algorithm}" for family in CASES for seed in range(3)
            for algorithm in ALG if family != "empty" or ALG[algorithm] != "G_object"}


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def emit(**fields):
    print(json.dumps(fields, separators=(",", ":"), sort_keys=True), flush=True)


def source_basis():
    paths = {Path(name) for name in (
        "Cargo.lock", "Cargo.toml", "rust-toolchain.toml", "architecture/graph_algorithms.json",
        "architecture/capabilities.json", DRIVER, TEST + "/fss_166_networkx.rs",
        TEST + "/networkx/corpus.rs", TEST + "/networkx/peer.rs", TEST + "/networkx/oracle.py")}
    for crate in ("fss-core", "fss-graph-algorithms", "fss-runtime"):
        base = Path("crates") / crate
        paths.add(base / "Cargo.toml")
        paths.update((base / "src").rglob("*.rs"))
    return digest("".join(f"{p} {digest(p.read_bytes())}\n" for p in sorted(paths)).encode())


def read_row(line):
    row = dict(zip(FIELDS, line.split("\t"), strict=True))
    version, family, seed, algorithm, count, _ = row["recipe"].split("|")
    key = f"{family}|{seed}|{algorithm}"
    if version != "v1" or key not in REQUIRED or int(count) > 16:
        raise ValueError("unexpected case")
    for field in FIELDS[3:10]:
        if not re.fullmatch("sha256:[0-9a-f]{64}", row[field]):
            raise ValueError("missing digest")
    for field in FIELDS[10:]:
        if not row[field].isdecimal():
            raise ValueError("invalid counter")
        row[field] = int(row[field])
    if row["operations"] > row["max_operations"] or row["entries"] > row["max_entries"]:
        raise ValueError("budget mismatch")
    same = digest(f"{key}|{row['answer']}".encode()) == row["oracle_digest"]
    if row["verdict"] != ("agreement" if same else "divergence"):
        raise ValueError("unbound answer")
    return dict(row, case=key, family=family, seed=int(seed), algorithm=algorithm,
                universe=ALG[algorithm], fixture=digest(row["recipe"].encode()),
                replay=f"python3 {DRIVER} --case '{key}'")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", help="Replay one family|seed|algorithm from a receipt")
    args = parser.parse_args()
    os.chdir(ROOT)
    if args.case is not None and args.case not in REQUIRED:
        parser.error("unknown case")
    wanted = {args.case} if args.case else REQUIRED
    started = time.monotonic_ns()
    basis = source_basis()
    registry = json.loads(Path("architecture/graph_algorithms.json").read_bytes())["algorithms"]
    registered = {item["id"] for item in registry}
    if not ALG.keys() <= registered:
        raise ValueError("missing registered algorithm")
    emit(stage="start", profile="fss-166.v1", source=basis,
         rustc=subprocess.check_output(["rustc", "-V"], text=True).strip(),
         interpreter=digest(Path("/usr/bin/python3").read_bytes()), oracle="networkx==3.6.1",
         oracle_pin=re.search(r'^PIN = "([0-9a-f]{64})"$',
                              Path(TEST + "/networkx/oracle.py").read_text(), re.M)[1],
         oracle_script=digest(Path(TEST + "/networkx/oracle.py").read_bytes()),
         lock=digest(Path("Cargo.lock").read_bytes()), expected=len(wanted),
         authority="CAP-AGENT-EXPLAIN-001", authority_generation=7, privacy_epoch=3,
         anchor_sequence=1, scope="synthetic only", certifies_absence=False,
         grants_effect_authority=False)
    env = dict(os.environ, CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
               FSS166_SOURCE=basis)
    env.pop("FSS_GRAPH_CASE", None)
    if args.case:
        env["FSS_GRAPH_CASE"] = args.case
    command = ["cargo", "test", "--locked", "--offline", "-p", "fss-graph-algorithms", "--features",
               "networkx-lab", "--test", "fss_166_networkx", "--", "--test-threads=1", "--nocapture"]
    seen = set()
    agreements = 0
    tests = False
    bound = False
    output = hashlib.sha256()
    with subprocess.Popen(command, stdout=subprocess.PIPE, env=env) as process:
        for raw in process.stdout:
            if raw.startswith(b"FSS166_SOURCE "):
                bound = raw.decode().strip() == "FSS166_SOURCE " + basis
                continue
            if raw.startswith(b"test result: ok. 3 passed; 0 failed;"):
                tests = True
            if not raw.startswith(b"FSS166\t"):
                print(raw.decode(errors="replace").rstrip(), file=sys.stderr)
                continue
            row = read_row(raw.removeprefix(b"FSS166\t").decode().removesuffix("\n"))
            if row["case"] in seen or row["case"] not in wanted:
                raise ValueError("duplicate or unexpected result")
            seen.add(row["case"])
            output.update(raw)
            agreements += int(row["verdict"] == "agreement")
            emit(stage="compare", **row)
        code = process.wait()
    exercised = {x.split("|")[-1] for x in seen}
    passed = code == 0 and tests and bound and agreements == len(wanted) and source_basis() == basis
    emit(stage="finish", source=basis, result="passed" if passed else "failed",
         agreements=agreements, divergences=len(seen)-agreements, error_only=0,
         missing=sorted(wanted-seen), unexercised_algorithms=sorted(registered-exercised),
         unsupported=["non-simple graphs", "signed/non-integer weights", "live sources"],
         rows_sha256=output.hexdigest(), elapsed_ms=(time.monotonic_ns()-started)//1_000_000,
         child_peak_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
         cargo_exit=code, source_bound=bound, lab_drained=True if passed else "unproven",
         qualified=False, controls="passed" if tests else "unproven",
         recovery=None if passed else "Check the pinned package and isolation, then replay the failed case.")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
