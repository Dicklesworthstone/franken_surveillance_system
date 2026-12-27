"""Independently replay a stopped-site Pulse width report or a raw lab transcript.

No binary execution, root access or retrieval. The hashes detect drift in a
controlled run. The harness that retains the run supplies its provenance.
"""
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

from rc_site import require, verify_pulse_evidence

PHASES = ("pending", "verified", "disconnected")
WIDTHS = range(11, 129)
HASH = r"sha256:[0-9a-f]{64}"
KEYS = ("phase", "width", "seq", "root", "journal", "receipt", "quote", "answer", "pack",
        "refused", "metrics")


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def unique(items):
    result = dict(items)
    require(len(items) == len(result), "duplicate field")
    return result


def observation(row, phase, width, root, receipt, floor):
    require(tuple(row) == KEYS and row["phase"] == phase and type(row["width"]) is int
            and row["width"] == width and type(row["refused"]) is bool
            and type(row["seq"]) is int and row["seq"] > 0 and row["receipt"] == receipt
            and all(re.fullmatch(HASH, row[k]) for k in ("root", "journal", "quote", "answer", "pack")),
            "missing, swapped or relabelled row")
    metrics = row["metrics"]
    require(isinstance(metrics, list) and len(metrics) == 24
            and all(type(n) is int and 0 <= n < 2**64 for n in metrics), "malformed measurements")
    wire, full, tokens, total, read, files, elapsed, peak, *pairs = metrics
    require(0 < wire <= 1536 < full <= 4194304 and 0 < tokens == (total + 3) // 4 <= 300
            and 0 < files <= read and min(elapsed, peak) > 0, "incorrect charge")
    # Each observation carries CLI (one LF) and MCP framed lengths. The final
    # pair belongs to the prior, still correctly priced, pending quote.
    count = 8 if phase == "verified" else 7
    require(pairs[0] == wire + 1 and pairs[2] == pairs[4] == full + 1
            and all(0 < pairs[i] < pairs[i+1] for i in range(0, 2 * count, 2))
            and not any(pairs[2 * count:]), "missing framed answer")
    if floor is not None:
        require((row["root"], row["seq"]) == (root["state_root"], root["sequence"])
                and (read, files) == (floor["bytes"], floor["files"])
                and tokens >= floor["tokens"] and total >= floor["reference_bytes"],
                "different evidence or less than the mandatory cost")
        if phase == "pending":
            require(total == floor["reference_bytes"], "changed mandatory pending context")


def widths(lines, site, floors, verified):
    programs = site["binaries"]
    expected = digest("".join(programs[k] for k in ("fss", "fss-daemon", "fss-mcp")).encode())
    lines = iter(lines)
    answers, quotes, bundles, journals = set(), set(), set(), set()
    results = {}
    for phase, proof in zip(PHASES, (site["accepted_receipt"], verified, "-"), strict=True):
        floor = floors[phase + "_loaded"] if phase != "disconnected" else None
        raw, rows, positions = [], [], set()
        for width in WIDTHS:
            line = next(lines, "")
            require(line.startswith("RC_T73_WIDTH ") and len(line) <= 2048, "missing width")
            doc = line.removeprefix("RC_T73_WIDTH ")
            row = json.loads(doc, object_pairs_hook=unique)
            observation(row, phase, width, site["restarted"], proof, floor)
            require(row["quote"] not in quotes and row["answer"] not in answers, "replayed quote")
            quotes.add(row["quote"])
            answers.add(row["answer"])
            positions.add((row["seq"], row["root"], row["journal"]))
            raw.append((doc + "\n").encode())
            rows.append(row)
        label, case, tools, bundle, tokens, size, read, files, stamp = next(lines, "").split()
        # Verify the independent full-grant measurement, which includes
        # optional items that disappear at the minimum admissible grant.
        price = [int(n) for n in (tokens, size, read, files)]
        require(all(r["metrics"][2:6] == price for r in rows), "different full-grant cost")
        require(label == "RC_T73_ROWS" and case == phase and hmac.compare_digest(tools, expected)
                and re.fullmatch(HASH, bundle) and hmac.compare_digest(stamp, digest(b"".join(raw)))
                and len(positions) == 1, "missing or mixed width proof")
        bundles.add(bundle)
        (position,) = positions
        journals.add(position[2])
        ok = [r["width"] for r in rows if not r["refused"]]
        refused = [r["width"] for r in rows if r["refused"]]
        require(11 in ok and 128 in refused, "fixture did not cross the wire boundary")
        results[phase] = dict(rows=len(rows), successful=len(ok), refused=len(refused),
                              consumed_tokens=price[0], estimator_bytes=price[1],
                              read_bytes=price[2], read_files=price[3],
                              first_refused=min(refused), last_success=max(ok),
                              max_compact=max(r["metrics"][0] for r in rows),
                              max_full=max(r["metrics"][1] for r in rows),
                              elapsed_ns=sum(r["metrics"][6] for r in rows),
                              peak_child_bytes=max(r["metrics"][7] for r in rows), digest=stamp)
    require(next(lines, None) is None and len(bundles) == 1 and len(journals) == 3,
            "duplicate row, changed bundle or unchanged journal")
    return dict(schema="rc_t73.widths.v1", programs=expected, bundle=bundles.pop(), phases=results)


def extract(transcript):
    return [line for line in transcript.splitlines() if "RC_T73_" in line]


def verify(raw):
    if raw.startswith("{"):
        stages = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
        (record,) = [s for s in stages if s["case"] == "witness-to-receipt"]
        require(record["observed"] == "pass" and record["exit"] == 0, "failed commissioning")
        site, floors = record["site"], record["pulse_limits"]
        verified = record["verified_receipt"]
        lines = record["pulse_width_rows"]
    else:
        require("test result: ok." in raw and "test result: FAILED" not in raw, "failed lab")
        (report,) = re.findall(r"(?m)^RC_T22_SITE (\{[^\n]+\})$", raw)
        site = json.loads(report, object_pairs_hook=unique)
        (verified,) = re.findall(r"(?m)^RC_T22_VERIFIED \d+ \S+ \S+ (" + HASH + ")$", raw)
        samples = re.findall(r"(?m)\bRC_T104_FLOOR ([^\n]+)$", raw)
        require(len(samples) == raw.count("RC_T104_FLOOR ") == 4, "missing measurements")
        floors = {}
        for sample in samples:
            phase, state, n, total, size, read, files, pack, receipt, inspected, rid = sample.split()
            floors[f"{phase}_{state}"] = dict(tokens=int(n), reference_bytes=int(total),
                pack_bytes=int(size), bytes=int(read), files=int(files), pack=pack, receipt=receipt,
                inspected_pack=inspected, inspected_receipt=rid)
        lines = extract(raw)
    verify_pulse_evidence(site, floors, verified)
    result = widths(lines, site, floors, verified)
    if raw.startswith("{"):
        require(result == record["pulse_widths"], "changed summary")
    return result


if __name__ == "__main__":
    try:
        require(len(sys.argv) == 2, "expected an RC-T22 transcript")
        with Path(sys.argv[1]).open("rb") as source:
            data = source.read(4 * 1024 * 1024 + 1)
        require(len(data) <= 4 * 1024 * 1024, "oversized transcript")
        print(json.dumps(verify(data.decode()), sort_keys=True))
    except Exception:
        sys.exit("RC-T73 width evidence refused")
