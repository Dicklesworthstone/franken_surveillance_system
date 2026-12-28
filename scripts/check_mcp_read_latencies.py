#!/usr/bin/env python3
"""Recompute the native four-reader gates from a private, pinned test run.

No binaries are launched. No request, response or preview is echoed. A late
run is a measured failure. Incomplete or inconsistent evidence is an error.
"""
import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

FIXTURE = "sha256:a463710047a9572ceed4315ee08e44d134b84b5835cfcb4eaf2b7d283241f890"
SHA = re.compile(r"sha256:[0-9a-f]{64}")
RING = 4 * 1024 * 1024
TOOLS = ("cancel commit doctor explain feedback handoff investigate plan query session_follow "
         "session_open session_orient session_resume wait").split()
PLAN = {
    "orient": ("session_orient", dict(view="brief", budget_tokens=1600)),
    "events": ("query", dict(target="events", max_entries=8)),
    "cameras": ("query", dict(target="cameras")),
    "follow": ("session_follow", dict(view="brief", max_entries=8)),
    "h3": ("query", dict(target="evidence-hydration", level="H3", import_id=FIXTURE,
                         segment_indices=[0], max_h3_frames=1)),
}
PINS = ("args", "request", "response", "anchor", "decision", "payload")


class Incomplete(ValueError):
    """Only static diagnostics may leave the reader."""


def require(ok, message):
    if not ok:
        raise Incomplete(message)


def object_fields(pairs):
    values = dict(pairs)
    require(len(values) == len(pairs), "duplicate field")
    return values


def parse(raw):
    def invalid(_value):
        raise Incomplete("non-finite number")
    return json.loads(raw, object_pairs_hook=object_fields, parse_float=Decimal, parse_constant=invalid)


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def stats(values):
    times = sorted(values)
    require(times and all(type(t) is int and 0 <= t < 2**64 for t in times), "invalid microseconds")
    out = dict(count=len(times), maxUs=times[-1])
    for p in (50, 95, 99):
        out[f"p{p}Us"] = times[(len(times) - 1) * p // 100]
    return out


def owner_stats(us):
    return {key.replace("Us", "Ms"): (Decimal(value) / 1000 if key.endswith("Us") else value)
            for key, value in us.items()}


def workload():
    for rpc in range(10, 30):
        yield ("warm", 0, rpc), "orient"
    for agent in range(4):
        yield ("first", agent, 2), "orient"
        rpc = 3
        for round_no in range(6):
            for op in ("orient", "cameras", "events", "follow"):
                yield ("concurrent", agent, rpc), op
                rpc += 1
            if round_no in (0, 3):
                yield ("concurrent", agent, rpc), "h3"
                rpc += 1


def read_samples(log):
    expected = dict(workload())
    rows = {}
    answers = {}
    anchors = {}
    follow = set()
    groups = defaultdict(list)
    for line in log.splitlines():
        if "MCP_READ_SAMPLE " not in line:
            continue
        row = parse(line.split("MCP_READ_SAMPLE ", 1)[1])
        require(row.keys() == {"group", "agent", "rpc", "op", "us", "error", "requestBytes",
                               "responseBytes", *PINS} and row["error"] is False, "invalid sample")
        require(all(type(row[k]) is int and 0 < row[k] <= 32 * 1024 * 1024
                    for k in ("rpc", "requestBytes", "responseBytes"))
                and type(row["agent"]) is int
                and all(isinstance(row[k], str) and SHA.fullmatch(row[k]) for k in PINS),
                "invalid sample identity")
        group, agent, rpc, op = (row[k] for k in ("group", "agent", "rpc", "op"))
        key = group, agent, rpc
        require(key not in rows and expected.get(key) == op, "unexpected reader, RPC, order or operation")
        rows[key] = row
        if op == "follow":
            follow.add(row["args"])
        else:
            require(row["args"] == sha(encode(PLAN[op][1])), "changed selector")
        phase = "warm" if group == "warm" else "live"
        require(anchors.setdefault(phase, row["anchor"]) == row["anchor"], "reader anchor drift")
        # The live ring and counters move. A static cursor, event page or
        # derivative under the same grant must keep its original answer.
        if op != "cameras":
            handle = (phase, op, None if op == "h3" else agent)
            answer = (row["decision"], row["payload"])
            require(answers.setdefault(handle, answer) == answer, "changed anchored answer")
        label = op if group == "concurrent" else group
        groups[label].append(row["us"])
        if group == "concurrent" and op != "h3":
            groups["reads"].append(row["us"])
    require(rows.keys() == expected.keys() and len(follow) == 1, "incomplete workload or split cursor")
    return rows, groups


def corpus():
    """The complete per-client wire order. A leading minus indicates a refusal."""
    cases = {
        "s1-ops-agent": ["initialize", "tools/list", "doctor"] + ["session_open"] * 2
            + ["session_orient"] * 25 + ["session_open"] + ["query"] * 8 + ["session_follow"]
            + ["explain"] * 3 + ["investigate"] * 16 + ["plan"] * 4
            + "commit wait commit commit plan feedback cancel cancel plan handoff session_resume".split()
            + "plan plan -commit wait commit commit plan cancel cancel".split() + ["plan", "commit"] * 4,
        "s1-hydration-agent": "initialize session_open query query -query query query".split(),
        "s2-cap-only": ["initialize", "-query"],
        "s2-flag-only": ["initialize", "-query", "-query"],
        "s2-h3-authorized": ["initialize", "query", "query"],
        "s2-admin": ("initialize session_open query query -query plan commit -plan -doctor "
                     "-session_orient -session_orient -query -query -plan -investigate -query "
                     "-session_resume -commit -doctor").split(),
    }
    for agent in range(4):
        cases[f"s3-agent-{agent}"] = ["initialize"] + [
            PLAN[op][0] for (phase, i, _), op in workload() if phase != "warm" and i == agent
        ]
    return cases


def check_transcript(report, wire, samples):
    require(len(wire) == report["transcriptBytes"] and sha(wire) == report["transcriptDigest"],
            "transcript identity mismatch")
    lines = wire.splitlines()
    require(len(lines) == report["transcriptEntries"] == 237, "incomplete transcript")
    calls, refusals, observed = Counter(), Counter(), set()
    shape, counts = corpus(), Counter()
    for raw in lines:
        row = parse(raw)
        require(row.keys() == {"scenario", "client", "rpcId", "method", "tool", "latencyUs", "isError",
                               "requestBytes", "responseBytes", "requestDigest", "responseDigest", "since"}
                and all(SHA.fullmatch(row[k]) for k in ("requestDigest", "responseDigest"))
                and all(type(row[k]) is int and 0 < row[k] <= 32 * 1024 * 1024
                        for k in ("requestBytes", "responseBytes"))
                and type(row["latencyUs"]) is int and 0 <= row["latencyUs"] < 2**64, "invalid transcript row")
        scenario, agent, rpc = row["scenario"], row["client"], row["rpcId"]
        counts[agent] += 1
        require(agent in shape and scenario == "scenario_" + agent[1]
                and type(rpc) is int and rpc == counts[agent] <= len(shape[agent]), "changed client or call order")
        item = shape[agent][rpc - 1]
        tool = item.removeprefix("-")
        native = tool in ("initialize", "tools/list")
        require(row["tool"] == (None if native else tool)
                and row["method"] == (tool if native else "tools/call")
                and row["isError"] is item.startswith("-")
                and ((scenario == "scenario_3" and tool == "session_follow") or row["since"] is None),
                "changed operation or refusal")
        calls[scenario] += 1
        if row["isError"]:
            refusals[scenario] += 1
        if scenario == "scenario_1" and agent == "s1-ops-agent" and 10 <= rpc < 30:
            key = ("warm", 0, rpc)
        elif scenario == "scenario_3":
            require(re.fullmatch("s3-agent-[0-3]", agent), "foreign reader")
            if rpc == 1 and row["method"] == "initialize":
                continue
            key = ("first" if rpc == 2 else "concurrent", int(agent[-1]), rpc)
        else:
            continue
        require(key in samples and key not in observed, "unexpected measured call")
        observed.add(key)
        sample = samples[key]
        method, args = PLAN[sample["op"]]
        if sample["op"] == "follow":
            require(re.fullmatch(r"anchor:[0-9a-f]{16}:7:e0:[0-9a-f]{64}", row["since"]),
                    "unexpected cursor")
            args = dict(since=row["since"], **args)
        request = dict(jsonrpc="2.0", id=rpc, method="tools/call", params=dict(name=method, arguments=args))
        req = json.dumps(request, separators=(",", ":")).encode()
        require(sha(encode(args)) == sample["args"] and row["tool"] == method
                and sample["request"] == row["requestDigest"] == sha(req)
                and len(req) == row["requestBytes"] == sample["requestBytes"]
                and sample["response"] == row["responseDigest"]
                and sample["responseBytes"] == row["responseBytes"]
                and row["isError"] is False and row["latencyUs"] == sample["us"],
                "timing and transcript disagree")
    require(len(observed) == len(samples)
            and calls == {"scenario_1": 98, "scenario_2": 27, "scenario_3": 112}
            and refusals == {"scenario_1": 2, "scenario_2": 16},
            "changed corpus or refusal counts")


def metrics(log, tails):
    def one(name):
        records = [line.split()[2:] for line in log.splitlines() if line.startswith("METRIC " + name + " ")]
        require(len(records) == 1, "missing or repeated owner measurement")
        return object_fields([v.split("=", 1) for v in records[0]])

    warm, live, stress = (one("mcp_" + key) for key in ("warm", "integrity", "stress"))
    require(warm["count"] == "20" and stress["rpcs"] == "104" and stress["corroborated"] == "24"
            and 0 < int(stress["peak_ring_bytes"]) < RING and int(stress["verified_batches"]) > 0,
            "missing workload or custody")
    needed = dict(sensors="8", tick_ms="12", ring_cap=str(RING), hints="8", active="0", leaked="0",
                  locked="0", errors="0", first="4", reads="96", h3="8", fixture=FIXTURE)
    require(all(live[k] == v for k, v in needed.items()), "changed camera load or incomplete shutdown")
    for metric, group, field, stat in (
        (warm, "warm", "p99_ms", "p99Us"), (warm, "warm", "max_ms", "maxUs"),
        (stress, "reads", "p99_ms", "p99Us"), (live, "reads", "max_ms", "maxUs"),
        (live, "h3", "h3_p99_ms", "p99Us"),
    ):
        require(Decimal(metric[field]) * 1000 == tails[group][stat], "owner percentile mismatch")
    held = re.findall(r"(?:^|\.\.\. )READER_COST (\d+) ([01]) (\d+) (\d+) (\d+\.\d+) (\d+)$", log, re.M)
    require(len(held) == 2, "missing held-capacity pair")
    pressure = []
    for values, expected in zip(held, [(51100, 1), (24000, 0)], strict=True):
        size, blocked, peak, rpcs, p99, drain = values
        require((int(size), int(blocked)) == expected and 0 < int(peak)
                and (int(peak) >= RING) == bool(expected[1]) and int(rpcs) == 24, "held-capacity mismatch")
        pressure.append(dict(payloadBytes=int(size), peakBytes=int(peak), blocked=bool(expected[1]),
                             drainMs=int(drain), p99Us=int(Decimal(p99) * 1000)))
    return dict(peakBytes=int(stress["peak_ring_bytes"]), batches=int(stress["verified_batches"]),
                corroborated=int(stress["corroborated"]), pressure=pressure)


PRIVACY = {
    "authority_bytes_unchanged_under_adversarial_gauntlet", "canary_leak_scanner_zero_leaks",
    "consumed_h1_cursor_replay_refused", "escape_hatch_and_path_traversal_refused",
    "h2_denied_without_capability", "h3_denied_without_capability", "h3_denied_without_visual_flag",
    "h3_overlapping_crop_mask_zero_leak", "h3_pixel_level_privacy_mask_zero_leak",
    "plaintext_secret_manifest_refused_without_echo", "uncorroborated_single_cam_alert_refused",
}


def check_cases(report, code, tails, measurements):
    def status(passed):
        return "PASS" if passed else "FAIL"

    warm = tails["warm"]["p99Us"] < 10_000
    live = tails["reads"]["p99Us"] < 15_000
    cases = dict(scenario1Lifecycle=status(warm), scenario2Adversarial="PASS",
                 scenario3Concurrency=status(live), deniedReader="PASS", heldCapacity="PASS")
    passed = warm and live
    require(report["schema"] == "fss.mcp_14_ops_e2e_report.v2" and report["step"] == 5
            and report["caseOutcomes"] == cases and report["verdict"] == status(passed)
            and code == (0 if passed else 101) and report["canaryLeaks"] == 0, "inconsistent five-case verdict")
    first, second, third = (report[k] for k in list(cases)[:3])
    for name, section in zip(cases, (first, second, third)):
        require(section and section["status"] == cases[name] and section["canaryLeaks"] == 0,
                "missing completed case")
    require(first["toolsVerified"] == TOOLS and first["toolsVerifiedCount"] == 14
            and first["tls13WebhookSignatureVerified"] is True and first["indeterminateEffectReconciled"] is True
            and first["warmOrientLatency"] == owner_stats(tails["warm"]), "lifecycle mismatch")
    for section in (first, third):
        require(section["daemonActiveTasksAfterStop"] == section["daemonLeakedObligationsAfterStop"] == 0,
                "incomplete drain")
    checks, proof = second["adversarialChecksMatrix"], second["redactedPixelProof"]
    require(checks.keys() == PRIVACY and all(v is True for v in checks.values())
            and proof["dimensions"] == [128, 96] and proof["maskRect"] == [16, 16, 48, 32]
            and proof["maskedPixelsChecked"] == proof["unmaskedPixelsChecked"] == 1536
            and proof["cropMaskedPixelsChecked"] == 768 and proof["maskedSentinelLeaks"] == 0
            and len(proof["maskedMaxRgb"]) == 3
            and all(type(n) is int and 0 <= n <= 32
                    for n in [*proof["maskedMaxRgb"], proof["maskedMaxLuma"], proof["cropMaxLuma"]])
            and proof["unmaskedMeanGreen"] > 160, "incomplete privacy control")
    require(third["cameraCount"] == 8 and third["concurrentAgents"] == 4 and third["totalRpcs"] == 104
            and third["deploymentLockedErrors"] == third["corruptOrProtocolErrors"] == 0
            and third["daemonVerifiedBatches"] == measurements["batches"]
            and third["orientQueryLatency"] == owner_stats(tails["reads"])
            and third["h3HydrationLatency"] == owner_stats(tails["h3"]), "load or distribution mismatch")
    return passed


def read(path, maximum=8192):
    require(path.is_file(), "missing regular input")
    with path.open("rb") as stream:
        raw = stream.read(maximum + 1)
    require(0 < len(raw) <= maximum, "empty or oversized input")
    return raw


def host_cost(before, after, resources, exit_code):
    def pressure(sample):
        lines = sample.decode().splitlines()
        require(len(lines) == 8, "missing host pressure")
        return [int(lines[0]), *[int(lines[i].rsplit("total=", 1)[1]) for i in (2, 4, 6)]]

    def number(name):
        prefix = "\t" + name + ": "
        found = [line[len(prefix):] for line in resources.decode().splitlines() if line.startswith(prefix)]
        require(len(found) == 1, "incomplete process costs")
        return Decimal(found[0])

    start, stop = pressure(before), pressure(after)
    wall, cpu, io, mem = (b - a for a, b in zip(start, stop, strict=True))
    require(wall > 0 and min(cpu, io, mem) >= 0 and number("Exit status") == exit_code,
            "unexpected host counters")
    return dict(wallNs=wall, startNs=start[0], cpuPressureUs=cpu, ioPressureUs=io, memoryPressureUs=mem,
                userUs=int(number("User time (seconds)") * 10**6),
                systemUs=int(number("System time (seconds)") * 10**6),
                maxRssKiB=int(number("Maximum resident set size (kbytes)")),
                preemptions=int(number("Involuntary context switches")))


def trial(directory):
    [step] = (directory / "reports/test-logs/mcp-14-ops").glob("run-*/step-5")
    wire = read(step / "mcp_14_ops_transcript.jsonl", 4 * 1024 * 1024)
    report_raw = read(step / "mcp_14_ops_e2e_report.json", 65536)
    report = parse(report_raw)
    require(re.fullmatch(r"run-\d+-\d+", report["runId"]) and report["runId"] == step.parent.name,
            "incorrect trial identity")
    log = read(directory / "output.log", 1024 * 1024).decode()
    code = int(read(directory / "exit"))
    host = host_cost(*(read(directory / k) for k in ("pre", "post", "resources")), code)
    rows, groups = read_samples(log)
    check_transcript(report, wire, rows)
    tails = {k: stats(v) for k, v in groups.items()}
    facts = metrics(log, tails)
    passed = check_cases(report, code, tails, facts)
    return dict(run=report["runId"], verdict="PASS" if passed else "FAIL", exit=code, host=host,
                report=sha(report_raw), transcript=sha(wire), log=sha(log.encode()), measurements=facts,
                latency=tails, requestBytes=sum(r["requestBytes"] for r in rows.values()),
                responseBytes=sum(r["responseBytes"] for r in rows.values())), groups


def study(root, source, condition, *, pin=None, minimum=10):
    require((re.fullmatch(r"[0-9a-f]{40}", source) or SHA.fullmatch(source))
            and condition in ("busy", "idle", "diagnostic"),
            "invalid build or condition")
    owners = read(root / "owners.sha256").decode().splitlines()
    names = ("harness", "fss", "fss-mcp", "fss-daemon")
    require(len(owners) == len(names) and all(
            re.fullmatch(r"[0-9a-f]{64}  " + re.escape(name), row)
            for name, row in zip(names, owners, strict=True)),
            "incomplete executable identities")
    programs = dict(zip(names, ("sha256:" + s[:64] for s in owners), strict=True))
    require(len(set(programs.values())) == len(programs), "ambiguous program identities")
    # Only digests are read from the owner list. Never open the paths it names.
    trial_paths = list(root.glob("trial-*"))
    require(minimum <= len(trial_paths) <= 100, "expected the complete series")
    series, aggregate = [], defaultdict(list)
    for n in range(1, len(trial_paths) + 1):
        path = root / f"trial-{n}"
        summary, groups = trial(path)
        if (path / "work.json").is_file():
            raw = read(path / "work.json")
            work = parse(raw)
            wire = read(path / "output.log", 1024 * 1024)
            cut = work["stdoutBytes"]
            require(work["reason"] == "exited" and work["groupEmpty"] is True and work["signals"] == []
                    and "cancelSignal" not in work and "drainAfter" not in work
                    and all(type(work[k]) is int and work[k] > 0 for k in ("groupId", "callerGroup"))
                    and work["groupId"] != work["callerGroup"] and wire[cut:cut + 1] == b"\n"
                    and work["childExit"] == summary["exit"] and work["stderrBytes"] == len(wire) - cut - 1
                    and work["stdoutDigest"] == sha(wire[:cut]) and work["stderrDigest"] == sha(wire[cut + 1:]),
                    "inconsistent process receipt")
            [build] = [parse(line.removeprefix(b"MCP_READ_BUILD ")) for line in wire[cut + 1:].splitlines()
                       if line.startswith(b"MCP_READ_BUILD ")]
            require(build["clean_tree"] is True and (build["git_commit_sha"] or build["manifest_root_sha256"]) == source
                    and build["binding_status"] in {"clean_git", "clean_archive"}, "different workload build")
            summary.update(build=build, work=sha(raw))
        else:
            raise Incomplete("missing process receipt")
        if series:
            previous = series[-1]["host"]
            require(summary["host"]["startNs"] >= previous["startNs"] + previous["wallNs"],
                    "repeated or overlapping trial")
        series.append(summary)
        for name, values in groups.items():
            aggregate[name].extend(values)
    for field in ("run", "report", "log", "transcript"):
        require(len({v[field] for v in series}) == len(series), "duplicate trial evidence")
    # The collector supplies source and load labels. Only an external pin can
    # link them and the recorded binary identities to a trusted experiment.
    measurement = dict(source=source, condition=condition, programs=programs, host=sha(read(root / "host")),
                       fixture=FIXTURE, estimator="floor((n-1)*p/100)", trials=series,
                       pooled={name: stats(values) for name, values in aggregate.items()})
    digest = sha(encode(measurement))
    require(pin is None or pin == digest, "study pin mismatch")
    return dict(measurement, digest=digest, pinned=pin is not None,
                passed=sum(row["verdict"] == "PASS" for row in series))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--source", required=True, help="full commit or archive manifest digest")
    parser.add_argument("--condition", choices=("busy", "idle", "diagnostic"), required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--inspect", action="store_true", help="compute identity without trusting it")
    mode.add_argument("--pin", help="independently retained sha256: digest of the entire measurement")
    args = parser.parse_args()
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    try:
        result = study(args.root, args.source, args.condition, pin=args.pin,
                       minimum=1 if args.inspect else 10)
    except Incomplete as err:
        print(err, file=sys.stderr)
        return 2
    except (ValueError, KeyError, OSError, TypeError, ArithmeticError, RecursionError, AttributeError):
        print("incomplete or unreadable latency evidence", file=sys.stderr)
        return 2
    result["readerCost"] = dict(wallNs=time.monotonic_ns() - started, cpuNs=time.process_time_ns() - cpu)
    print(encode(result).decode())
    return 0 if result["passed"] == len(result["trials"]) else 1


if __name__ == "__main__":
    sys.exit(main())
