#!/usr/bin/env python3
"""Reproduce the FSS-169/170 ledger, spool and scoped absence checks as JSONL."""
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SEARCH = ROOT / "crates/fss-search"
COMMAND = ["cargo", "test", "--locked", "--offline", "-p", "fss-search",
           "--test", "quill", "--", "--nocapture", "--test-threads=1"]


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def emit(**fields):
    print(json.dumps(fields, sort_keys=True, separators=(",", ":")), flush=True)


def main():
    inputs = [Path(__file__).resolve(), ROOT / "rust-toolchain.toml", ROOT / "Cargo.lock",
              ROOT / "architecture/publication_primitives.json", SEARCH / "Cargo.toml",
              *sorted(SEARCH.rglob("*.rs"))]
    basis = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs}
    emit(scenario="FSS-169/170", seed=169, oracle="canonical object map, latest revision",
         authority="synthetic site:lab, metadata only, grant-1", schema_epoch=1,
         policy_epoch=1, privacy_epoch=1, adapter_epoch=0, analyzer="fss.search.family.latest.v1",
         schema="fss.search.root.v1", cost="COST-SEARCH-001", inputs=basis,
         rustc=subprocess.check_output(["rustc", "-Vv"], text=True, cwd=ROOT).strip(),
         reproduce="python3 scripts/e2e/fss_169_quill.py", command=COMMAND)
    output = subprocess.check_output(COMMAND, cwd=ROOT, text=True, timeout=900)
    rows = []
    for line in output.splitlines():
        if "QUILL " in line:
            fields = dict(s.split("=", 1) for s in line.split("QUILL ", 1)[1].split())
            rows.append({k: int(v) if v.isdecimal() else v for k, v in fields.items()})
    seals = [r for r in rows if r["transition"] == "provisional-sealed-reopened"]
    others = {r["transition"]: r for r in rows if r not in seals}
    review = others.get("coverage-reopened", {})
    if ("test result: ok. 5 passed; 0 failed; 0 ignored;" not in output
            or len(rows) != 9 or [r["sequence"] for r in seals] != [12, 24, 36, 48]
            or any(r["comparisons"] != r["sequence"] * 9 for r in seals)
            or set(others) != {"reject", "pressure-rebuild", "interrupted-retry", "refused", "coverage-reopened"}
            or (review["keys"], review["rejected"], review["revocations"]) != (3, 12, 9)
            or review["physical_absence"] != "false"
            or others["pressure-rebuild"]["root"] != seals[-1]["root"]
            or others["interrupted-retry"]["cancellations"] != 8):
        raise SystemExit("incomplete or inconsistent FSS-169/170 observations")
    review["physical_absence"] = False
    for row in rows:
        emit(**row)
    emit(result="passed", comparisons=seals[-1]["comparisons"], root=seals[-1]["root"],
         metadata_certificate=review["certificate"], physical_absence=False,
         observations=sha(json.dumps(rows, sort_keys=True).encode()), divergences=0,
         exclusions=["physical absence", "external search admission", "release qualification"])


if __name__ == "__main__":
    main()
