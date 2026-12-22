#!/usr/bin/env python3
"""RC-53 read-only bootstrap inventory. No closure, execution or release authority.

Compare a pinned commit with a br listing, its direct edges and the JSONL export.
Emit only bounded identities and discrepancies. Never execute a cited path.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import resource
import sqlite3
import subprocess
import sys
import time

from foreign_model_runtime_absence import lex_rust
from qualification_receipt import read_bundle_bytes, safe_bundle_path

EPIC = "fss-rc-bridge-epic-tzu2o"
ID = re.compile(r"[a-zA-Z0-9_.-]{1,120}")
REFERENCE = re.compile(
    r"(?<![\w./-])(?:crates|scripts|tests|registries|architecture|docs|proofs|qualification-artifacts)/"
    r"[\w./-]{1,230}?\.(?:rs|py|sh|jsonl?|toml|md|log|sha256)\b"
)
MOVES = {
    "crates/fss-reference/src/slo_model_001.rs": 34,
    "crates/fss-ledger/src/slo_recovery_001.rs": 35,
    "crates/fss-ledger/tests/slo_recovery_001_qualification_contract.rs": 35,
    "crates/fss-cli/tests/slo_recovery_001_external_reader_contract.rs": 35,
    "crates/fss-publication/src/slo_release_001.rs": 36,
    "crates/fss-core/src/slo_accounting_001.rs": 39,
}


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ERR-RC53-DUPLICATE")
    return obj


def index(rows):
    result = {}
    for row in rows:
        key = row["id"]
        if not ID.fullmatch(key) or not ID.fullmatch(row["status"]) or len(result) >= 20_000:
            raise ValueError("ERR-RC53-TRACKER")
        if key in result:
            raise ValueError("ERR-RC53-DUPLICATE")
        result[key] = row
    return result


def jsonl(data):
    return index(json.loads(line, object_pairs_hook=unique) for line in data.splitlines() if line.strip())


def edges(row, kind):
    ids = [d["depends_on_id"] for d in row.get("dependencies", []) if d["type"] == kind]
    if len(ids) > 1024 or any(not ID.fullmatch(i) for i in ids) or len(ids) != len(set(ids)):
        raise ValueError("ERR-RC53-EDGES")
    return sorted(ids)


def identity(row):
    if row is None:
        return None
    return {"status": row["status"], "parents": edges(row, "parent-child"),
            "blocksOn": edges(row, "blocks"), "reasonDigest": digest((row.get("close_reason") or "").encode())}


def blockers(rows):
    return sorted((key, dep, rows.get(dep, {}).get("status", "unknown"))
                  for key, row in rows.items() if row["status"] == "closed"
                  for dep in edges(row, "blocks") if rows.get(dep, {}).get("status") != "closed")


def command(root, *args):
    result = subprocess.run(args, cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                            check=True, timeout=120)
    if len(result.stdout) > 64 * 1024 * 1024:
        raise ValueError("ERR-RC53-LIMIT")
    return result.stdout


def live_rows(root):
    # br list omits edge identities. Join them from a read-only transaction,
    # refusing a different database or a tracker edit during the capture.
    db = root / ".beads/beads.db"
    if not db.is_file() or db.is_symlink():
        raise ValueError("ERR-RC53-TRACKER")
    listing = command(root, "br", "--db", str(db), "--no-auto-import", "--no-auto-flush",
                      "list", "--all", "--limit", "0", "--json")
    rows = index(json.loads(listing, object_pairs_hook=unique)["issues"])
    conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        conn.execute("BEGIN")
        states = {k: (s, reason or "", desc or "") for k, s, reason, desc in conn.execute(
            "SELECT id,status,close_reason,description FROM issues WHERE status != 'tombstone'")}
        if states != {k: (r["status"], r.get("close_reason") or "", r.get("description") or "")
                      for k, r in rows.items()}:
            raise ValueError("ERR-RC53-TRACKER-CHANGED")
        for key, dep, kind in conn.execute("SELECT issue_id,depends_on_id,type FROM dependencies"):
            if key in rows:
                rows[key].setdefault("dependencies", []).append({"type": kind, "depends_on_id": dep})
        # br list also omits comments. Retain only scoped path candidates,
        # never the text itself or a claim that the paths were exercised.
        for key, text in conn.execute("SELECT issue_id,text FROM comments"):
            if key in rows:
                rows[key].setdefault("comments", []).append({"text": text})
    finally:
        conn.close()
    return rows


def test_names(data):
    rust = lex_rust(data.decode(), mask_strings=True)
    return sorted(set(re.findall(r"#\s*\[\s*test\s*\]\s*(?:#\[[^\]]+\]\s*)*fn\s+(\w+)", rust)))


def cargo_targets(data):
    # Static references only. An invocation or a filter is never evidence of a run.
    for line in data.decode().replace("\\\n", " ").splitlines():
        if not re.match(r'^\s*(?:run_bounded_cargo\s+"[^"]+"\s+)?cargo\s+test\s+', line):
            continue
        package = re.search(r"\s-p\s+(fss-[\w-]+)\b", line)
        if package:
            for name in re.findall(r"\s--test\s+([\w-]+)\b", line):
                yield f"crates/{package[1]}/tests/{name}.rs"
            module = re.search(r"\s--\s+(\w+)::tests::", line)
            if module and "--lib" in line:
                yield f"crates/{package[1]}/src/{module[1]}.rs"


class Snapshot:
    def __init__(self, root, commit):
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError("ERR-RC53-REF")
        self.root = root
        self.commit = commit
        try:
            resolved = command(root, "git", "--no-replace-objects", "rev-parse", "--verify",
                               commit + "^{commit}").decode().strip()
            if resolved != commit:
                raise ValueError("ERR-RC53-REF")
            self.tree = command(root, "git", "--no-replace-objects", "rev-parse", commit + "^{tree}").decode().strip()
            listing = command(root, "git", "--no-replace-objects", "ls-tree", "-rz", self.tree)
        except subprocess.CalledProcessError as exc:
            raise ValueError("ERR-RC53-REF") from exc
        self.blobs = {}
        for entry in listing.split(b"\0"):
            if entry:
                header, path = entry.split(b"\t", 1)
                mode, _, oid = header.decode().split()
                if mode in ("100644", "100755"):
                    self.blobs[path.decode()] = oid

    def committed(self, path):
        return command(self.root, "git", "--no-replace-objects", "cat-file", "blob", self.blobs[path])

    def verify_export(self, root, names):
        if root.resolve() == self.root.resolve() or (root / ".git").exists():
            raise ValueError("ERR-RC53-EXPORT")
        checked = 0
        for name in sorted(set(names)):
            path = safe_bundle_path(root, name)
            if path is None or path.exists() != (name in self.blobs):
                raise ValueError("ERR-RC53-EXPORT")
            if name in self.blobs:
                raw = read_bundle_bytes(root, Path(name), limit=64 << 20)
                if raw != self.committed(name):
                    raise ValueError("ERR-RC53-EXPORT")
                checked += 1
        return checked

    def artifact(self, name):
        path = safe_bundle_path(self.root, name)
        if path is None or not REFERENCE.fullmatch(name) or Path(name).as_posix() != name:
            return {"state": "unsafe"}
        oid = self.blobs.get(name)
        row = {"path": name, "gitBlob": oid}
        if not path.is_file():
            row["state"] = "missing"
            if name in MOVES:
                self.migration(name, row)
            return row
        try:
            data = read_bundle_bytes(self.root, Path(name))
            row["sha256"] = digest(data)
            row["state"] = ("local_only" if not oid else
                            "exact" if data == self.committed(name) else "stale")
            if name.endswith(".rs"):
                names = test_names(data)
                row.update(tests=names[:64], testCount=len(names))
            if name.endswith(".sh"):
                targets = sorted(set(cargo_targets(data)))
                row.update(targets=[self.artifact(t) for t in targets[:32]], targetCount=len(targets))
            if name.endswith(".json") and name.startswith("qualification-artifacts/"):
                row["proof"] = self.proof(data)
        except (OSError, ValueError, RecursionError):
            row["state"] = "unreadable"
        return row

    def migration(self, name, row):
        # A scoped mapping, named Rust tests and a matching Cargo target are
        # required. This establishes a local move only, never historical parity.
        runner = f"scripts/e2e/rc_t{MOVES[name]}_contract.sh"
        new = "crates/fss-qual-sim/" + name.split("/", 2)[2]
        replacement = self.artifact(new)
        if not replacement.get("testCount"):
            return
        try:
            data = read_bundle_bytes(self.root, Path(runner))
            if new in cargo_targets(data):
                row.update(state="migrated", replacement=replacement, runner=runner,
                           runnerDigest=digest(data))
        except (OSError, ValueError):
            return

    def proof(self, data):
        try:
            proof = json.loads(data, object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return "invalid"
        if not isinstance(proof, dict):
            return "invalid"
        if proof.get("status") in ("INCOMPLETE", "FAIL", "failed", "cancelled"):
            return "incomplete"
        if proof.get("schema") == "fss.rc_t36.summary.v2":
            if not all(isinstance(proof.get(k), str) and re.fullmatch("sha256:[a-f0-9]{64}", proof[k])
                       for k in ("executable", "source_digest", "stagesDigest", "logDigest")):
                return "invalid"
            source = proof.get("anchor")
        else:
            source = proof.get("source_digest")
        if source and source != "git:" + self.commit:
            return "stale"
        return "unexercised"


def children(rows):
    return {key for key, row in rows.items()
            if key.startswith(EPIC + ".") or EPIC in edges(row, "parent-child")}


def handoffs(snapshot):
    cited = {}
    hashes = {}
    pattern = re.compile(r"(?:docs/)?[\w.-]*HANDOFF[\w.-]*\.(?:json|md)")
    paths = {p.relative_to(snapshot.root).as_posix()
             for base in (snapshot.root, snapshot.root / "docs")
             for p in base.glob("*HANDOFF*") if p.suffix in (".json", ".md")}
    paths.update(p for p in snapshot.blobs if pattern.fullmatch(p))
    if len(paths) > 512:
        raise ValueError("ERR-RC53-LIMIT")
    for name in sorted(paths):
        if not pattern.fullmatch(name):
            raise ValueError("ERR-RC53-HANDOFF")
        local = snapshot.root / name
        versions = []
        if local.is_file():
            versions.append(("local", read_bundle_bytes(snapshot.root, Path(name))))
        if name in snapshot.blobs:
            versions.append(("commit", snapshot.committed(name)))
        for scope, raw in versions:
            label = scope + "/" + name
            hashes[label] = digest(raw)
            for key in set(re.findall(r"\bfss-rc-[\w-]+(?:\.\d+)*\b", raw.decode())):
                cited.setdefault(key, []).append(label)
    return hashes, cited


def inventory(snapshot, live, exported, pinned):
    ledgers = {"live": live, "export": exported, "commit": pinned}
    hashes, cited = handoffs(snapshot)
    members = {k: children(v) for k, v in ledgers.items()}
    keys = set.union(*members.values())
    if not keys or len(keys) > 2048 or not live or not exported or not pinned:
        raise ValueError("ERR-RC53-SCOPE")
    findings = []
    artifacts = {}
    tracker_drift = []
    for key in sorted(keys):
        versions = {name: identity(rows.get(key)) for name, rows in ledgers.items()}
        if versions["live"] != versions["export"]:
            tracker_drift.append({"id": key, "live": versions["live"], "export": versions["export"]})
        if not any(v and v["status"] == "closed" for v in versions.values()):
            continue
        gaps = ["unexercised"]
        if versions["live"] != versions["export"]:
            gaps.append("tracker_export_drift")
        if versions["live"] != versions["commit"]:
            gaps.append("commit_drift")
        if any(v and v["parents"] != [EPIC] for v in versions.values()):
            gaps.append("parent_mismatch")
        if any(v["status"] == "closed"
               and any(rows.get(dep, {}).get("status") != "closed" for dep in v["blocksOn"])
               for name, rows in ledgers.items() if (v := versions[name])):
            gaps.append("unresolved_blocker")
        paths = {}
        leads = {}
        for scope, rows in ledgers.items():
            row = rows.get(key, {})
            reason = row.get("close_reason") or ""
            for name in sorted(set(REFERENCE.findall(reason))):
                paths.setdefault(name, []).append(scope)
            # Proposed work and discussion can locate missing witnesses.
            # Neither supplies a citation in the closure itself.
            comments = {p for c in row.get("comments", []) for p in REFERENCE.findall(c["text"])}
            for name in sorted(set(REFERENCE.findall(row.get("description") or ""))):
                leads.setdefault(name, []).append(scope + "/description")
            for name in sorted(comments):
                leads.setdefault(name, []).append(scope + "/comment")
        if not paths:
            gaps.append("no_literal_artifact")
        names = paths.keys() | leads.keys()
        if len(names) > 128 or len(artifacts.keys() | names) > 4096:
            raise ValueError("ERR-RC53-LIMIT")
        for name in sorted(names):
            if name not in artifacts:
                artifacts[name] = snapshot.artifact(name)
        findings.append({"id": key, "records": versions, "references": paths,
                         "leads": leads, "handoffs": cited.get(key, []), "residuals": gaps})
    return {
        "schema": "fss.rc53.inventory.v1", "scope": "local_diagnostic", "credited": 0,
        "commit": snapshot.commit, "tree": snapshot.tree, "handoffs": hashes,
        "bridge": {k: dict(Counter(ledgers[k][i]["status"] for i in v)) for k, v in members.items()},
        "dottedIds": {k: dict(Counter(ledgers[k][i]["status"] for i in v if i.startswith(EPIC + ".")))
                      for k, v in members.items()},
        "nonterminalDirectBlockers": {k: blockers(v) for k, v in ledgers.items()},
        "trackerDrift": tracker_drift,
        "artifacts": artifacts, "closedRows": findings,
        "replay": [
            "mkdir EMPTY_EXPORT",
            f"git --no-replace-objects archive {snapshot.commit} | tar -x -C EMPTY_EXPORT",
            f"python3 -B scripts/rc53_bridge_reconciliation.py --commit {snapshot.commit} "
            "--export EMPTY_EXPORT --output NEW_DIRECTORY",
        ],
    }


def export_inputs(report):
    paths = {".beads/issues.jsonl", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml"}
    paths.update(name.split("/", 1)[1] for name in report["handoffs"])
    for name, item in report["artifacts"].items():
        paths.add(name)
        paths.update(target["path"] for target in item.get("targets", []) if "path" in target)
        if item.get("replacement"):
            paths.update((item["runner"], item["replacement"]["path"]))
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="full Git commit object ID")
    parser.add_argument("--export", required=True, type=Path, help="independent git archive export")
    parser.add_argument("--output", type=Path, required=True, help="fresh diagnostic directory")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        args.output.mkdir(mode=0o700)
    except OSError:
        sys.exit("ERR-RC53-REUSED-OUTPUT")
    started = time.monotonic_ns()
    attempt = {"schema": "fss.rc53.attempt.v1", "case": "bridge_inventory", "seed": 53,
               "scope": "live_br_export_and_commit", "expected": "inventory_complete",
               "executable": digest(Path(__file__).read_bytes()), "cancelled": False,
               "observed": "unknown", "error": "ERR-RC53-INPUT", "unresolved": None,
               "proofDigest": None, "bytes": 0}
    try:
        snapshot = Snapshot(root, args.commit)
        attempt.update(commit=snapshot.commit, tree=snapshot.tree)
        raw = read_bundle_bytes(root, Path(".beads/issues.jsonl"), limit=64 << 20)
        pinned = snapshot.committed(".beads/issues.jsonl")
        report = inventory(snapshot, live_rows(root), jsonl(raw), jsonl(pinned))
        names = export_inputs(report)
        present = snapshot.verify_export(args.export, names)
        report["exportCheck"] = {"matchedBlobs": present, "confirmedAbsent": len(names) - present}
        if raw != read_bundle_bytes(root, Path(".beads/issues.jsonl"), limit=64 << 20):
            raise ValueError("ERR-RC53-TRACKER-CHANGED")
        report.update(exportDigest=digest(raw), committedExportDigest=digest(pinned))
        data = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(data) > 8 << 20:
            raise ValueError("ERR-RC53-LIMIT")
        with (args.output / "inventory.json").open("xb") as stream:
            stream.write(data)
        attempt.update(observed="inventory_complete", error=None, unresolved=len(report["closedRows"]),
                       proofDigest=digest(data), bytes=len(data))
    except KeyboardInterrupt:
        attempt.update(cancelled=True, error="ERR-RC53-CANCELLED")
    except subprocess.TimeoutExpired:
        attempt.update(error="ERR-RC53-TIMEOUT")
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OSError,
            sqlite3.Error, subprocess.CalledProcessError) as exc:
        if re.fullmatch("ERR-RC53-[A-Z-]+", str(exc)):
            attempt.update(error=str(exc))
    attempt.update(elapsedNs=time.monotonic_ns() - started,
                   peakRss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    line = json.dumps(attempt, sort_keys=True)
    with (args.output / "attempts.jsonl").open("x") as stream:
        stream.write(line + "\n")
    print(line)
    return int(attempt["error"] is not None)


if __name__ == "__main__":
    sys.exit(main())
