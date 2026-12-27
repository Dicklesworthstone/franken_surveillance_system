"""RC-T73. Private duplex peer of commissioning_alert_contract::widths.

The caller checks the stopped journal in Rust. One compact document crosses the
pipe first. The two readers have to agree before any full Pulse is requested.
The only retained measurements are numbers and typed identities.
"""
import json
import resource
import socket
import subprocess
import sys
import time
from pathlib import Path

from rc_site import (check_gap, checked, cli, commission_snapshot, commissioning_binaries,
                     disconnected, fingerprint, reader_env, require, snapshot)
from rc_standing import fixture_directories, mcp_reads, pending_cost, sha

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_agent_reply import Reader, Rejected, WIRE_STOP, strict_json

PHASES = ("pending", "verified", "disconnected")
WIDTHS = range(11, 129)
STALE = "ERR-AGENT-SESSION-STALE-001"
SHORT = "ERR-AGENT-CONTEXT-INCOMPLETE-001"
ROUTES = ("compact", "full", "paid", "short", "foreign", "legacy", "stale", "pending")


def commission(bins, root):
    with socket.socket() as peer:
        peer.bind(("127.0.0.1", 0))
        url = f"rtsp://127.0.0.1:{peer.getsockname()[1]}/never"
        cli(bins, "quickstart", url, "--root", root, "--site", "site:t32",
            "--camera-id", "sensor:fixed", "--no-model")
        first, second = (commission_snapshot(bins, root, disconnected(bins, root, "sensor:fixed"))
                         for _ in range(2))
        require(second["sequence"] > first["sequence"] and first["events"] == second["events"] == 0,
                "lost disconnected restart")


def rejected(reader, wire, who, grant):
    try:
        reader.verify_compact(wire, who, grant)
    except Rejected:
        return
    raise RuntimeError("unexpected grant")


def send(raw):
    sys.stdout.buffer.write(raw + b"\n")
    sys.stdout.buffer.flush()


def receive(maximum):
    raw = sys.stdin.buffer.readline(maximum + 1)
    require(raw.endswith(b"\n"), "missing observation")
    return raw[:-1].decode()


def measure(bins, root, phase, state, reader, operation, proof, width):
    start = time.monotonic_ns()
    principal = "principal:" + "p" * (width - 10)
    observations = {}

    def read(route, query, who=principal, error=None):
        if "view" in query:
            args = ["--view", "pulse", "--budget-tokens", "300",
                    "--compact" if query["compact"] else "--full"]
        else:
            args = ["--hydrate-compact", query["hydrate_compact"],
                    "--max-hydration-bytes", str(query["max_hydration_bytes"])]
        proc = subprocess.run(["fss", "orient", "--root", root, "--json", "--principal", who, *args],
                              env=reader_env(bins), timeout=30, capture_output=True)
        require(proc.returncode == (5 if error else 0) and b"FSS_SECRET_CANARY" not in proc.stderr
                and proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1,
                "unexpected read or framing")
        native = proc.stdout[:-1]
        doc = checked(native)
        if error:
            require(doc["outcome"] == "refused" and doc["payload"] is None and doc["errorId"] == error
                    and doc["resnapshotRequired"] is (error == STALE), "incorrect refusal")
            require(doc["principalId"] == who and doc["inputAnchor"] == page["inputAnchor"],
                    "unbound refusal")
            require(all(doc["budgets"]["consumed"][k] == costs[k] > 0
                        for k in ("bytes", "storageOperations")), "unpriced refusal")
        observations[route] = [query, native, bool(error), len(proc.stdout)]
        return native

    wire = read("compact", dict(view="pulse", budget_tokens=300, compact=True))
    summary = reader.verify_compact(wire, principal, 4 * 1024 * 1024)
    quote = checked(wire)
    price = summary["fullBytes"]
    require(summary["wireBytes"] == len(wire) <= 1536 and quote["hydration"]["budgetTokens"] == 300,
            "unexpected quote")
    other = "principal:q"
    legacy = wire.replace(b"fss.agent_response_compact_envelope.v1", b"fss.agent_response_envelope.v1")
    rejected(reader, wire, principal, price - 1)
    rejected(reader, wire, other, price)
    rejected(reader, legacy, principal, price)
    send(wire)
    require(int(receive(16)) == price, "price disagreement")
    prior = receive(1536) if phase == "verified" else None

    def replay(route, source, grant, who=principal, error=None):
        return read(route, dict(hydrate_compact=source, max_hydration_bytes=grant), who, error)

    paid = replay("paid", wire.decode(), price)
    require(paid == read("full", dict(view="pulse", budget_tokens=300, compact=False))
            and reader.verify_compact(wire, principal, price, paid)["hydrated"], "different full answer")
    page = strict_json(paid)
    check_gap(page, state, True)
    p = page["payload"]
    costs = page["budgets"]["consumed"]
    receipt = p["compressionReceipt"]
    total = sum(len(v.encode()) for i in p["contextPack"]["items"]
                for v in (i["itemId"], i["kind"], i["content"], *i["basis"], *i["expansionHandles"]))
    require(0 < (total + 3) // 4 == receipt["actualTokens"] == costs["tokens"] <= 300
            and receipt["targetTokens"] == 300 and not quote["absenceCertified"]
            and quote["protectedWorlds"] == ["world:site:unobserved-activity"]
            and quote["obligations"] == p["obligations"], "wrong cost or protected facts")
    if phase == "pending":
        pending_cost(page, state, operation, proof, 300, principal)
    else:
        require(not p["obligations"], "spurious obligation")
    if quote["outcome"] == "ok":
        (gap,) = quote["coverageGaps"]
        require(state["coverage_digest"] in gap and "not_observable" in gap, "lost exact gap")
    else:
        require(quote["compressionReceipt"]["stop"] == WIRE_STOP and not quote["coverageGaps"],
                "wrong wire refusal")
    replay("short", wire.decode(), price - 1, error=SHORT)
    replay("foreign", wire.decode(), price, other, STALE)
    replay("legacy", legacy.decode(), price, error=STALE)
    replaced = wire.decode().replace(quote["anchor"]["root"], "sha256:" + "0" * 64)
    replay("stale", replaced, 1, error=STALE)
    if prior:
        replay("pending", prior, checked(prior.encode())["hydration"]["fullBytes"], error=STALE)
    for group, who in ((ROUTES[:4], principal), (["foreign"], other), (ROUTES[5:], principal)):
        entries = [observations[k] for k in group if k in observations]
        frames = mcp_reads(bins, root, [r[0] for r in entries], who)
        for row, (frame, size) in zip(entries, frames, strict=True):
            result = frame["result"]
            (item,) = result["content"]
            require(item["type"] == "text" and item["text"].encode() == row[1]
                    and result["isError"] is row[2], "CLI/MCP divergence")
            row.append(size)
    sizes = [n for key in ROUTES for n in (observations[key][3:] if key in observations else [0, 0])]
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    metrics = [len(wire), price, costs["tokens"], total, costs["bytes"], costs["storageOperations"],
               time.monotonic_ns() - start, peak * (1 if sys.platform == "darwin" else 1024), *sizes]
    send(paid)
    send(" ".join(map(str, metrics)).encode())


def run(phase, bins, directory):
    if phase == "commission":
        commission(bins, directory / "lost")
        return
    require(phase in PHASES, "unknown phase")
    root = directory / ("lost" if phase == "disconnected" else "site")
    operation, proof = receive(256).split()
    before, programs = fingerprint(root), commissioning_binaries(bins)
    state = snapshot(bins, root, "site:t32")
    status = cli(bins, "status", "--root", root)
    (sample,) = status["native_coverage"]
    require(sample["historical_status"] == "not_observable" and sample["active_gaps"] > 0
            and sample["current_activity"] == "unknown", "missing historical outage")
    state.update(coverage_digest=sample["payload_digest"], events=status["events"]["count"])
    if phase != "disconnected":
        (op,) = status["standing_alerts"]["operations"]
        require(op["receipt_digest"] == proof and op["operation_digest"] == "sha256:" + sha(operation.encode())
                and op["state"] == ("adapter_accepted" if phase == "pending" else "verified"),
                "journal disagreement")
    def export(flags):
        return subprocess.run(["fss", "capabilities", *flags], env=reader_env(bins), timeout=30,
                              capture_output=True, check=True).stdout
    bundle = export(["--json", "--schema-bundle"])
    reader = Reader(bundle, sha(export(["--schema-bundle", "--json"])))
    send(("sha256:" + sha("".join(programs[k] for k in ("fss", "fss-daemon", "fss-mcp")).encode())).encode())
    send(("sha256:" + sha(bundle)).encode())
    for width in WIDTHS:
        try:
            measure(bins, root, phase, state, reader, operation, proof, width)
        except Exception:
            print(f"RC_T73_REFUSED {phase} {width}", file=sys.stderr)
            raise
    require(before == fingerprint(root) and programs == commissioning_binaries(bins),
            "stopped site or executables changed")


if __name__ == "__main__":
    try:
        run(sys.argv[1], *fixture_directories(sys.argv[2:]))
    except Exception as exc:
        # Only local line numbers. Child output may contain private material.
        frame = exc.__traceback__
        while frame:
            if frame.tb_frame.f_code.co_filename == __file__:
                print(f"RC_T73_STAGE {frame.tb_lineno}", file=sys.stderr)
            frame = frame.tb_next
        sys.exit(1)
