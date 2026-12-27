"""Sealed RC-T22 lab peer. Only ephemeral loopback sockets and a fresh test root."""

import hashlib
import hmac
import json
import os
import re
import resource
import select
import socket
import ssl
import struct
import subprocess
import sys
import time
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

from rc_site import (
    CommissioningRefusal,
    OrientationRefusal,
    check_gap,
    checked,
    cli,
    commission_snapshot,
    commissioning_binaries,
    commissioning_watch,
    disconnected,
    drain,
    fingerprint,
    play,
    reader_env,
    require,
    start,
    stop_child,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ExecutableDrift(RuntimeError):
    """A competing build changed the test inputs during the incident."""


def lab(tool, *args, data=None):
    require(tool in ("ffmpeg", "openssl"), "unknown lab tool")
    return subprocess.run([tool, *args], input=data, capture_output=True, check=True, timeout=30).stdout


def make_pictures(rgb):
    # FFmpeg is a fixture encoder here. Decode, custody and inference use the daemon.
    require(sha(rgb) == "7645e51351aa12662a99b3f4e4dc7fddab7c4e7de6c507231ee3a400bd1324bd",
            "silhouette drift")
    avc = lab("ffmpeg", "-nostdin", "-v", "error", "-f", "rawvideo", "-pix_fmt",
              "rgb24", "-s", "360x640", "-r", "25", "-i", "pipe:0", "-c:v", "libx264",
              "-profile:v", "baseline", "-preset", "ultrafast", "-crf", "28",
              "-threads", "1", "-pix_fmt", "yuv420p", "-f", "h264", "pipe:1", data=rgb)
    units = re.split(b"\x00\x00\x00?\x01", avc)[1:]
    require([u[0] & 31 for u in units] == [7, 8, 6, 5, 1, 1, 1, 1], "unexpected AVC structure")
    return units, sha(avc)


def send_pictures(peer, url, units):
    play(peer, url, units)
    seq = 0
    for i, unit in enumerate([units[0], *units]):
        picture = (unit[0] & 31) in (1, 5)
        # RFC 6184 FU-A for large pictures. Keep the marker on the last fragment.
        parts = [unit]
        if len(unit) > 12000:
            parts = []
            for p in range(1, len(unit), 12000):
                flags = (128 if p == 1 else 0) | (64 if p + 12000 >= len(unit) else 0)
                parts.append(bytes([(unit[0] & 224) | 28, (unit[0] & 31) | flags])
                             + unit[p:p + 12000])
        for n, part in enumerate(parts):
            last = picture and n + 1 == len(parts)
            packet = struct.pack("!BBHII", 128, 224 if last else 96, seq, max(0, i - 4) * 3600, 7)
            peer.sendall(b"$\x00" + struct.pack("!H", len(packet) + len(part)) + packet + part)
            seq += 1
        time.sleep(0.04)
    return seq


def local_identity(directory):
    key, crt = directory / "test.key", directory / "test.crt"
    lab("openssl", "req", "-new", "-x509", "-newkey", "ed25519", "-nodes", "-days", "1",
        "-keyout", key, "-out", crt, "-subj", "/CN=127.0.0.1", "-addext",
        "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE")
    public = lab("openssl", "x509", "-in", crt, "-pubkey", "-noout")
    pin = sha(lab("openssl", "pkey", "-pubin", "-outform", "der", data=public))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(crt, key)
    return context, "sha256:" + pin


def receive(tls, signing_key):
    raw = bytearray()
    while len(raw) < 65536:
        part = tls.recv(4096)
        require(part, "early EOF at local receiver")
        raw.extend(part)
        header, split, body = raw.partition(b"\r\n\r\n")
        if not split:
            continue
        lines = bytes(header).split(b"\r\n")
        require(lines[0] == b"POST /check HTTP/1.1", "unexpected local route")
        received = {}
        for line in lines[1:]:
            name, value = line.split(b":", 1)
            require(name.lower() not in received, "duplicate header")
            received[name.lower()] = value.strip()
        if len(body) == int(received[b"content-length"]):
            break
    else:
        raise RuntimeError("oversized request")
    delivery = received[b"x-fss-delivery-id"]
    signed = received[b"x-fss-timestamp"] + b"." + delivery + b"." + body
    signature = b"sha256=" + hmac.digest(signing_key, signed, "sha256").hex().encode()
    require(hmac.compare_digest(received[b"x-fss-signature-256"], signature),
            "invalid notification signature")
    payload = checked(body)
    require(payload["operation_id"].encode() == delivery
            and payload["idempotency_key"].encode() == received[b"idempotency-key"],
            "wire identity drift")
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Request-Id: local-test\r\nConnection: close\r\n\r\n"
    tls.sendall(response)
    return payload, "sha256:" + sha(bytes(raw) + response)


def mcp_reads(bins, root, queries, principal="principal:commission"):
    calls = [
        ("initialize", dict(protocolVersion="2025-11-25", capabilities={},
                            clientInfo=dict(name="commission", version="1"))),
        ("notifications/initialized", {}),
    ]
    calls.extend(("tools/call", dict(name="session_orient", arguments=q)) for q in queries)
    frames = [dict(jsonrpc="2.0", method=m, params=v, **({} if i == 1 else {"id": i}))
              for i, (m, v) in enumerate(calls)]
    peer = subprocess.run(
        ["fss-mcp", "--root", root, "--principal", principal], env=reader_env(bins),
        input="".join(json.dumps(f) + "\n" for f in frames).encode(),
        capture_output=True, timeout=45, check=True,
    )
    require(b"FSS_SECRET_CANARY" not in peer.stderr, "MCP disclosed a secret")
    # Multiple reads may complete in any order. Require one response per ID.
    pages = {}
    for line in peer.stdout.splitlines(keepends=True):
        reply = checked(line)
        key = reply["id"]
        require(type(key) is int and key not in pages and reply["jsonrpc"] == "2.0",
                "duplicate or malformed MCP answer")
        pages[key] = (reply, len(line))
    require(set(pages) == {0, *range(2, len(calls))}
            and "result" in pages[0][0], "unexpected MCP response set")
    return [pages[i] for i in range(2, len(calls))]


def mcp_gap(bins, root, state, standing_obligation=None):
    ((page, _),) = mcp_reads(bins, root, [dict(view="brief", budget_tokens=1024)])
    require(not page["result"]["isError"], "missing MCP orientation")
    oriented = json.loads(page["result"]["content"][0]["text"])
    check_gap(oriented, state)
    if standing_obligation is not None:
        require(oriented["payload"]["obligations"] == [standing_obligation],
                "MCP lost the pending standing notification")
    anchor = oriented["payload"]["anchor"]
    require(anchor["capsuleSequence"] == state["sequence"]
            and anchor["authorityRoot"] == state["state_root"], "MCP anchor drift")
    state["mcp_sequence"] = anchor["capsuleSequence"]


def pending_cost(page, state, operation, proof, budget, principal="principal:commission"):
    """Independent reader for RC-T104. Price UTF-8 fields once across the whole pack."""
    p = page["payload"]
    frame, pack, receipt = p["situationFrame"], p["contextPack"], p["compressionReceipt"]
    anchor = p["anchor"]
    debt = "ob:standing:" + sha(operation.encode())[:32]
    warning = f"Obligation {debt} for operation {operation} is pending."
    effect = f"claim:effect:{operation}:local-state"
    world = "world:site:unobserved-activity"
    coverage = "claim:coverage:site"
    risk = "context:at-risk:sha256:" + sha(warning.encode())
    action = "context:affordance:affordance:orient:reorient"
    required = {risk, action, "context:obligation:" + debt, "context:frame:summary",
                "context:world:" + world, "context:epistemic:" + coverage,
                "context:epistemic:" + effect}
    items = {i["itemId"]: i for i in pack["items"]}
    require(len(items) == len(pack["items"]) and set(items) == required, "wrong mandatory set")
    require(page["outcome"] == "ok" and page["principalId"] == principal
            and page["effectiveViewId"] == receipt["viewId"] == pack["viewId"] == "AVIEW-001"
            and anchor == page["inputAnchor"] == pack["anchor"] == frame["anchor"]
            == receipt["sourceAnchor"] and anchor["capsuleSequence"] == state["sequence"]
            and anchor["authorityRoot"] == state["state_root"]
            and p["contractBasis"] == pack["contractBasis"] == page["contractBasis"]
            and receipt["outputDigest"] == pack["packDigest"]
            and page["compressionReceiptId"] == pack["compressionReceiptId"] == receipt["receiptId"],
            "unbound Pulse")
    require(receipt["criticalPreservation"] == dict(knownCriticalItems=len(required),
            omittedCriticalItems=0, omittedInvalidations=0, omittedContradictions=0),
            "critical loss")
    check_gap(page, state, True)
    gap = items["context:epistemic:" + coverage]
    (root,) = gap["basis"]
    (residual,) = frame["worldEnvelope"]["adversarialResiduals"]
    require(gap["epistemicState"] == "not_observable" and "not absence" in gap["content"]
            and re.fullmatch("sha256:[a-f0-9]{64}", root)
            and root in page["proofPointers"]
            and items["context:world:" + world]["basis"] == [coverage]
            and residual["residualId"] == world and residual["affectedScopes"] == [coverage]
            and residual["protectedLossClass"] == "high"
            and residual["whyNotRuledOut"] == [f"Evidence root {root} keeps it live."],
            "unrecoverable coverage witness or residual")
    local = items["context:epistemic:" + effect]
    (cell,) = [c for c in frame["knowledgeCells"] if c["cellId"] == effect]
    require(p["obligations"] == frame["obligations"] == [debt]
            and items["context:obligation:" + debt]["basis"] == [debt]
            and items[risk]["basis"] == [frame["frameId"]]
            and items[risk]["content"] == "Pending for sole operation."
            and local["epistemicState"] == cell["knowledgeState"] == "indeterminate"
            and local["basis"] == cell["supportingEvidence"] == [proof]
            and local["content"] == cell["value"] and "adapter_accepted" in cell["value"],
            "notification lost its unresolved state")
    headline = items["context:frame:summary"]
    require(headline["content"].startswith(f'{state["events"]} events, 0 imports, 1 obligation open.')
            and any(h.endswith("/coverage") for h in headline["basis"])
            and items[action]["content"].startswith("session.orient:") and world in items[action]["basis"],
            "incorrect presence, coverage handle or next read")
    costs = {key: sum(len(s.encode("utf-8")) for s in
                      (key, i["kind"], i["content"], *i["basis"], *i["expansionHandles"]))
             for key, i in items.items()}
    tokens = (sum(costs.values()) + 3) // 4
    counters = page["budgets"]
    require(tokens == receipt["actualTokens"] == pack["tokenCount"] == counters["consumed"]["tokens"]
            and tokens <= budget == receipt["targetTokens"] == counters["requested"]["tokens"]
            and counters["remaining"]["tokens"] == budget - tokens, "incorrect token price")
    return dict(tokens=tokens, components=costs, pack_bytes=receipt["actualBytes"],
                receipt=receipt["receiptId"], pack=pack["packDigest"], coverage_root=root,
                observed_op_receipt=proof, obligation=debt)


def price_document(document, state, operation, proof, budget):
    page = checked(document)
    facts = pending_cost(page, state, operation, proof, budget)
    receipt = json.dumps(page["payload"]["compressionReceipt"], ensure_ascii=False,
                         separators=(",", ":")).encode()
    require(document.count(receipt) == 1, "unmeasured compression receipt")
    return dict(facts, receipt_bytes=len(receipt), document_bytes=len(document),
                answer="sha256:" + sha(document), authority=page["inputAnchor"]["authorityRoot"])


def test_reader(page, state, operation, proof):
    # Two equal-length edits cannot be caught by merely recomputing the price.
    for change in ("presence", "status", "gap", "world"):
        altered = deepcopy(page)
        p = altered["payload"]
        items = p["contextPack"]["items"]
        if change == "presence":
            frame = next(i for i in items if i["kind"] == "frame")
            frame["content"] = "9" + frame["content"][1:]
        elif change == "status":
            item = next(i for i in items if "adapter_accepted" in i["content"])
            item["content"] = item["content"].replace("adapter_accepted", "effect_confirmed")
        elif change == "gap":
            items.remove(next(i for i in items if i["itemId"] == "context:epistemic:claim:coverage:site"))
        else:
            p["situationFrame"]["worldEnvelope"]["adversarialResiduals"][0]["protectedLossClass"] = "low"
        try:
            pending_cost(altered, state, operation, proof, 300)
        except RuntimeError:
            continue
        raise RuntimeError("reader accepted changed mandatory content")


def pulse_boundaries(bins, root, state, operation, proof):
    """Observe the first paid read, both refusals, recovery and a bound replay."""
    start_ns = time.monotonic_ns()
    principal = "principal:commission"
    incomplete = "ERR-AGENT-CONTEXT-INCOMPLETE-001"
    stale = "ERR-AGENT-SESSION-STALE-001"
    counts = {}

    def read(label, *args, code=0, who=principal):
        proc = subprocess.run(["fss", "orient", "--root", root, "--principal", who,
                               "--json", *args], env=reader_env(bins), capture_output=True, timeout=30)
        if code == 0 and proc.returncode and "--view" in args and proc.stdout:
            raise OrientationRefusal(args[args.index("--view") + 1], proc.returncode, checked(proc.stdout))
        require(proc.returncode == code and b"FSS_SECRET_CANARY" not in proc.stderr,
                "wrong Pulse status")
        counts[label] = dict(cli_bytes=len(proc.stdout), cli_exit=code)
        if code == 2:
            require(not proc.stdout and b"ERR-CLI-MALFORMED-VALUE-001" in proc.stderr,
                    "wrong oversized request refusal")
            return b""
        require(proc.stdout.endswith(b"\n") and b"FSS_SECRET_CANARY" not in proc.stdout,
                "invalid orientation response")
        return proc.stdout[:-1]

    maximum = read("max", "--view", "pulse", "--full", "--budget-tokens", "300")
    page = checked(maximum)
    price = price_document(maximum, state, operation, proof, 300)
    test_reader(page, state, operation, proof)
    floor = price["tokens"]
    require(120 < floor <= 300, "test no longer crosses the Pulse target")
    exact = read("exact", "--view", "pulse", "--full", "--budget-tokens", str(floor))
    paid = price_document(exact, state, operation, proof, floor)
    require(paid["components"] == price["components"], "mandatory facts changed at exact fit")
    short = read("short", "--view", "pulse", "--full", "--budget-tokens", str(floor - 1), code=5)
    refusal = checked(short)
    require(refusal["inputAnchor"] == page["inputAnchor"] and refusal["payload"] is None
            and refusal["outcome"] == "refused" and refusal["errorId"] == incomplete
            and refusal["safeRetry"] == "no" and refusal["recoveryClass"] == "never_unchanged"
            and refusal["compressionReceiptId"] is None and "--view brief" in " ".join(refusal["degradation"]),
            "unusable refusal")
    counters = refusal["budgets"]
    require(counters["requested"]["tokens"] == counters["remaining"]["tokens"] == floor - 1
            and counters["consumed"]["tokens"] == 0
            and all(counters["consumed"][key] == page["budgets"]["consumed"][key] > 0
                    for key in ("bytes", "storageOperations")), "free or incomplete failed read")
    brief = read("brief", "--view", "brief", "--full", "--budget-tokens", "1024")
    recovered = checked(brief)
    check_gap(recovered, state)
    require(recovered["inputAnchor"] == page["inputAnchor"]
            and recovered["payload"]["obligations"] == [price["obligation"]]
            and proof in recovered["proofPointers"], "recovery changed the pending state")
    read("over", "--view", "pulse", "--full", "--budget-tokens", "301", code=2)
    compact = read("compact", "--view", "pulse", "--compact", "--budget-tokens", "300")
    small = checked(compact)
    require(small.get("outcome") == "ok" and 0 < len(compact) <= 1536,
            "one pending delivery needs a successful Pulse within 1536 UTF-8 bytes")
    require(len(small["coverageGaps"]) == 1 and small["coverageStatus"] == "not_observable",
            "compact Pulse lost the native coverage boundary")
    offer = small["hydration"]
    (gap,) = small["coverageGaps"]
    require(state["coverage_digest"] in gap and "sensor:fixed" in gap
            and "zone:entry" in gap and "not_observable" in gap and "Current activity unknown" in gap,
            "compact lost the exact gap")
    require(small["wireProfile"] == "compact_pulse" and small["obligations"] == [price["obligation"]]
            and small["protectedWorlds"] == ["world:site:unobserved-activity"]
            and small["compressionReceipt"]["coverageGaps"] == 1
            and small["compressionReceipt"]["obligations"] == 1
            and small["compressionReceipt"]["protectedWorlds"] == 1
            and not small["absenceCertified"] and small["compressionReceipt"]["digest"] == price["pack"]
            and offer["requires"].split()[-2:] == ["--hydrate-compact", "--max-hydration-bytes"]
            and offer["answer"] == "sha256:" + sha(maximum) and offer["fullBytes"] == len(maximum)
            and offer["budgetTokens"] == 300 and offer["estimatedTokens"] == (len(maximum) + 3) // 4,
            "misleading compact quote")
    require(small["decisionFingerprint"] == page["decisionFingerprint"]
            and small["payloadDigest"] == page["payloadDigest"]
            and re.fullmatch(r"sha256:[a-f0-9]{64}", small["contractBasisDigest"]),
            "compact and full answers disagree")
    canonical = json.dumps(small, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    commitment = dict(basis=small["contractBasisDigest"], decision=page["decisionFingerprint"],
                      payload=page["payloadDigest"], sorted_json="sha256:" + sha(canonical))
    require(all(re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in commitment.values()),
            "unrecognized compact receipt digest")
    replay = ("--hydrate-compact", compact.decode(), "--max-hydration-bytes")
    length = str(len(maximum))
    require(read("replay", *replay, length) == maximum, "replay changed a fact")
    partial = read("under", *replay, str(len(maximum) - 1), code=5)
    foreign = read("foreign", *replay, length, code=5, who="principal:other")
    require(checked(partial)["errorId"] == incomplete and checked(foreign)["errorId"] == stale,
            "unbound replay")

    def compare(entries, who=principal):
        replies = mcp_reads(bins, root, [query for _, query, _ in entries], who)
        for (key, _, expected), (reply, size) in zip(entries, replies, strict=True):
            counts[key]["mcp_bytes"] = size
            if key == "over":
                require("result" not in reply and reply["error"] == dict(
                    code=-32602, message="Arguments refused by the canonical CLI parser"),
                    "MCP accepted 301 or returned the wrong refusal")
            else:
                result = reply["result"]
                (content,) = result["content"]
                require(content["type"] == "text" and content["text"].encode() == expected
                        and result["isError"] == (counts[key]["cli_exit"] != 0),
                        "MCP answer differs from the canonical CLI")

    compare([("max", dict(view="pulse", budget_tokens=300, compact=False), maximum),
             ("exact", dict(view="pulse", budget_tokens=floor, compact=False), exact),
             ("short", dict(view="pulse", budget_tokens=floor - 1, compact=False), short),
             ("brief", dict(view="brief", budget_tokens=1024, compact=False), brief),
             ("over", dict(view="pulse", budget_tokens=301, compact=False), None)])
    hydration = dict(hydrate_compact=compact.decode(), max_hydration_bytes=len(maximum))
    compare([("compact", dict(view="pulse", budget_tokens=300, compact=True), compact),
             ("replay", hydration, maximum),
             ("under", dict(hydration, max_hydration_bytes=len(maximum) - 1), partial)])
    compare([("foreign", hydration, foreign)], "principal:other")
    return dict(maximum=price, exact=paid, reads=counts, refused=incomplete, foreign=stale,
                over_cli="ERR-CLI-MALFORMED-VALUE-001", over_mcp=-32602, changed_inputs_refused=4,
                unresolved=1, historical_gap=state["coverage_digest"],
                read_bytes=counters["consumed"]["bytes"], read_files=counters["consumed"]["storageOperations"],
                compact_commitment=commitment, compact_document_bytes=len(compact),
                within_1536=len(compact) <= 1536,
                elapsed_ns=time.monotonic_ns() - start_ns,
                peak_child_bytes_so_far=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
                * (1 if sys.platform == "darwin" else 1024))


def recover_pending(bins, directory, source, standing, sink):
    """Observe one unresolved delivery from a cold, permanently fenced copy."""
    before = fingerprint(source)
    original = cli(bins, "status", "--root", source)
    started = time.monotonic_ns()
    grant = ("--allow-originals",)
    plan = cli(bins, "backup", "plan", "--root", source, *grant)
    pin = plan["manifest_digest"]
    history = plan["daemon_history"]
    require(plan["profile"] == "reference-native-with-daemon-and-agent-v2"
            and "vault" in plan["excluded_roots"] and (source / "vault").is_dir()
            and history["dispatch_authorized"] is False and len(history["journals"]) == 4
            and plan["agent_state"] is not None and plan["standing_effects_root"],
            "incomplete recovery profile")
    bundle, dest = directory / "backup", directory / "restored"
    made = cli(bins, "backup", "create", "--root", source, "--bundle", bundle, "--approve", pin, *grant)
    manifest = (bundle / "MANIFEST").read_bytes()
    require("sha256:" + sha(manifest) == pin and os.fsencode(source) not in manifest
            and not (bundle / "payload/vault").exists() and fingerprint(source) == before,
            "wrong recovery pin, vault or source change")
    offline = directory / "offline"
    source.rename(offline)
    try:
        args = ("--bundle", bundle, "--expect", pin, *grant)
        checked_bundle = cli(bins, "backup", "inspect", *args)
        restored = cli(bins, "backup", "restore", "--root", dest, *args)
        fence = restored["restoration"]
        require(fence["alert_effects_disabled"] is True and fence["agent_mutations_disabled"] is True
                and fence["effect_reconciliation_performed"] is False and not (dest / "vault").exists()
                and not any((dest / name).exists() for name in history["journals"]),
                "historical evidence acquired live authority")
        status = cli(bins, "status", "--root", dest)
        first_query_us = (time.monotonic_ns() - started) // 1000
        cold = cli(bins, "backup", "plan", "--root", dest, *grant)
        for result in (made, checked_bundle, restored, cold):
            require(result["daemon_history"] == history
                    and result["standing_effects_root"] == plan["standing_effects_root"],
                    "stopped history or local receipt drifted")
        require(status["anchor"]["commit_sequence"] == original["anchor"]["commit_sequence"] + 1
                and status["standing_alerts"] == standing == original["standing_alerts"]
                and standing["unresolved"] == 1
                and all(status[k] == original[k] for k in (
                    "events", "sensors", "native_coverage", "coverage_witness_sources",
                    "imports", "effects", "obligations"))
                and not select.select([sink], [], [], 0)[0],
                "unresolved event, coverage, obligations or delivery changed")
    finally:
        offline.rename(source)
    require(fingerprint(source) == before, "original changed during cold recovery")
    return dict(manifest=pin, manifest_bytes=len(manifest), payload_bytes=plan["total_bytes"],
                history=history["history_digest"], fence=fence["fence_digest"],
                sequence=status["anchor"]["commit_sequence"], first_query_us=first_query_us,
                unresolved=standing["unresolved"], receipt=standing["operations"][0]["receipt_digest"],
                dispatch_authorized=history["dispatch_authorized"])


def run(bins, directory, progress):
    os.umask(0o077)
    programs = commissioning_binaries(bins)
    root = directory / "site"
    units, avc_digest = make_pictures((directory / "scene.rgb").read_bytes())
    context, pin = local_identity(directory)
    secret, password = directory / "hook", directory / "pass"
    signing_key = os.urandom(24).hex().encode()
    secret.write_bytes(signing_key)
    password.write_text(os.urandom(24).hex())
    sensor = "sensor:fixed"
    model = Path("models/yolox-nano/yolox_nano.fmpk").resolve()
    extra = ("--vault-dir", root / "vault", "--passphrase-file", password,
             "--motion-sampling", "continuous-v1", "--sentinel-frames", "1")
    with socket.socket() as camera, socket.socket() as sink:
        for sock in (camera, sink):
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(20)
        sink.listen(2)
        url = f"rtsp://127.0.0.1:{camera.getsockname()[1]}/live"
        notify = f"https://127.0.0.1:{sink.getsockname()[1]}/check"
        progress.stage = "commission"
        quick = cli(bins, "quickstart", url, "--site", "site:t32", "--camera-id", sensor,
                    "--dimensions", "360x640", "--root", root, "--model", model, "--notify",
                    notify, "--single-camera-alerts", "--pin-spki", pin,
                    "--vault-passphrase-file", password, "--notify-secret-file", secret)
        require(quick["commissioning"]["alert"] == "configured"
                and quick["detector_model"]["sha256"] == "sha256:" + sha(model.read_bytes()),
                "missing rule or detector")
        progress.stage = "disconnected"
        commission_snapshot(bins, root)
        review = commissioning_watch(bins, root)
        negative = disconnected(bins, root, sensor, extra)
        offline = commission_snapshot(bins, root, negative)
        review(offline)
        mcp_gap(bins, root, offline)
        require(offline["events"] == 0 and not select.select([sink], [], [], 0)[0]
                and not (root / "effects/standing_alerts.fssj").exists(),
                "disconnected source attempted dispatch")
        review = commissioning_watch(bins, root)
        progress.stage = "receiver"
        camera.listen(1)
        proc = start(bins, root, 110, extra)
        receipt = None
        try:
            peer, _ = camera.accept()
            with peer:
                peer.settimeout(6)
                packets = send_pictures(peer, url, units)
                camera.close()
                deadline = time.monotonic() + 180
                while proc.poll() is None and time.monotonic() < deadline:
                    if select.select([sink], [], [], 0.1)[0]:
                        require(receipt is None, "duplicate send")
                        connection, _ = sink.accept()
                        with connection:
                            connection.settimeout(6)
                            with context.wrap_socket(connection, server_side=True) as tls:
                                receipt = receive(tls, signing_key)
                        # A synchronous inference tick may temporarily withhold the status socket.
                        break
                require(receipt is not None, "missing authenticated notification")
                progress.stage = "evidence"
                while proc.poll() is None and time.monotonic() < deadline:
                    live = subprocess.run(["fss", "site", "status", "--root", root, "--json"],
                                          env=reader_env(bins), capture_output=True, timeout=10)
                    if live.returncode == 0:
                        result = checked(live.stdout)
                        (row,) = result["cameras"]
                        if row["frames_ingested"] > 0:
                            break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("missing live frame")
                health = cli(bins, "site", "status", "--root", root, "--camera", sensor)
                require(result["pid"] == proc.pid and row["camera_id"] == health["camera_id"]
                        == sensor and health["stream_generation"] > 0 and packets > 5,
                        "unproved live camera")
            stop = drain(proc)
        finally:
            stop_child(proc)
        final = commission_snapshot(bins, root, stop)
        payload, transcript = receipt
        # Derive the expected identity from the authenticated wire delivery,
        # independently of all status and orientation projections.
        obligation = "ob:standing:" + sha(payload["operation_id"].encode())[:32]
        review(final, standing_obligation=obligation)
        mcp_gap(bins, root, final, obligation)
        compact = cli(bins, "orient", "--view", "brief", "--compact", "--root", root,
                      "--principal", "principal:commission")
        require(compact["payload"]["obligations"] == [obligation], "compact view lost the pending send")
        event = payload["event"]
        witness = stop["first_admitted_single_sensor_model_witness"]
        require(witness["package_digest"] == quick["detector_model"]["sha256"]
                and witness["stream_generation"] == health["stream_generation"]
                and witness["witness_digest"] == payload["event_revision_digest"]
                and event["zone_ids"] == ["zone:entry"] and event["kind"] == "unknown_presence"
                and event["lifecycle"] == "witnessed",
                "missing source, model or event linkage")
        require(event["revision"] == 1 and event["event_id"].startswith("evt:single:")
                and event["corroboration"] == "none_single_sensor"
                and event["policy_basis"] == "operator_standing_single_sensor_rule"
                and "UNCORROBORATED" in event["summary"] and stop["corroborated_events"] == 0,
                "incorrect single-sensor projection")
        standing = cli(bins, "status", "--root", root)["standing_alerts"]
        (op,) = standing["operations"]
        require(op["state"] == "adapter_accepted" and standing["unresolved"] == 1
                and op["operation_digest"] == "sha256:" + sha(payload["operation_id"].encode()),
                "missing local operation or premature verification")
        progress.stage = "pricing"
        final["pulse"] = pulse_boundaries(bins, root, final, payload["operation_id"], op["receipt_digest"])
        progress.stage = "restart"
        restart = disconnected(bins, root, sensor, extra)
        resumed = commission_snapshot(bins, root, restart)
        mcp_gap(bins, root, resumed, obligation)
        progress.stage = "resumed"
        resumed["pulse"] = pulse_boundaries(bins, root, resumed, payload["operation_id"], op["receipt_digest"])
        require(not select.select([sink], [], [], 0)[0]
                and cli(bins, "status", "--root", root)["standing_alerts"] == standing,
                "resend or receipt drift on restart")
        progress.stage = "recovery"
        recovery = recover_pending(bins, directory, root, standing, sink)
        if programs != commissioning_binaries(bins):
            raise ExecutableDrift
        return dict(sensor=sensor, frames=row["frames_ingested"], packets=packets, binaries=programs,
                    site_generation=quick["commissioning"]["generation"],
                    witness=witness, motion_sampling="continuous-v1", sentinel_frames=1,
                    stream_generation=health["stream_generation"],
                    model_sha256=sha(model.read_bytes()), avc_sha256=avc_digest,
                    manifest=quick["daemon_manifest_digest"], disconnected=offline,
                    streamed=final, restarted=resumed, transcript=transcript,
                    operation=payload["operation_id"], event_id=event["event_id"],
                    rule=event["rule_id"], event_root=payload["event_root"],
                    revision_digest=payload["event_revision_digest"],
                    accepted_receipt=op["receipt_digest"], recovery=recovery)


def fixture_directories(arguments):
    """Resolve the two existing inputs once, before the local peer starts."""
    require(len(arguments) == 2, "expected a binary directory and fixture directory")
    binaries, directory = (Path(value).resolve(strict=True) for value in arguments)
    require(binaries.is_dir() and directory.is_dir(), "invalid fixture directories")
    for name in ("fss", "fss-mcp", "fss-daemon"):
        require((binaries / name).is_file() and os.access(binaries / name, os.X_OK),
                "missing executable")
    return binaries, directory


if __name__ == "__main__":
    progress = SimpleNamespace(stage="inputs")
    try:
        binaries, directory = fixture_directories(sys.argv[1:])
        print(json.dumps(run(binaries, directory, progress), separators=(",", ":")))
    except (OrientationRefusal, CommissioningRefusal) as error:
        print(error, file=sys.stderr)
        raise SystemExit(1) from None
    except ExecutableDrift:
        print("RC_T22_REFUSED executable_set_changed", file=sys.stderr)
        raise SystemExit(1) from None
    except Exception as error:
        # An exception can contain a path, endpoint, command line or receipt.
        # Only the local step and numeric failure code cross the process boundary.
        code = error.returncode if isinstance(error, subprocess.CalledProcessError) else 1
        print(f"RC_T22_REFUSED {progress.stage} {code} UNCLASSIFIED", file=sys.stderr)
        raise SystemExit(1) from None
