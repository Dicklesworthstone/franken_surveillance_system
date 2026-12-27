"""Local binary checks on newly commissioned roots, isolated from real sites."""

import base64
import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def reader_env(bins):
    """Resolve fss and fss-mcp exclusively inside this build, including child readers."""
    directory = Path(bins).resolve(strict=True)
    require(directory.is_dir() and os.pathsep not in str(directory),
            "expected one local binary directory")
    return {**os.environ, "PATH": str(directory)}


def checked(raw):
    require(b"FSS_SECRET_CANARY" not in raw, "secret in output")
    return json.loads(raw)


def commissioning_binaries(bins):
    result = {}
    for name in ("fss", "fss-daemon", "fss-mcp"):
        with (bins / name).open("rb") as binary:
            result[name] = hashlib.file_digest(binary, "sha256").hexdigest()
    return result


def verify_commissioning_results(transcript, required):
    """Only libtest result rows can witness the named T22 receiver checks."""
    header, marker, _ = transcript.partition("\nsuccesses:\n")
    require(marker, "missing captured commissioning output")
    starts = list(re.finditer(r"(?m)^running (\d+) tests?$", header))
    require(len(starts) == 1, "ambiguous commissioning run")
    rows = header[starts[0].end():].strip().splitlines()
    matches = [re.fullmatch(r"test ([\w:]+) \.\.\. ok", row) for row in rows]
    passed = [m[1] for m in matches if m]
    require(len(passed) == len(rows) == int(starts[0][1])
            and len(set(passed)) == len(passed), "inconsistent commissioning results")
    require(required and len(required) == len(passed) and set(required) == set(passed),
            "unexpected commissioning test inventory")
    totals = re.findall(
        r"(?m)^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
        r"(?:; finished in [0-9]+(?:\.[0-9]+)?s)?$", transcript,
    )
    require(transcript.count("test result:") == 1 and totals == [str(len(passed))],
            "inconsistent commissioning count")


def dashboard_observations(transcript, site, verified):
    """Bind the two browser observations and the offline replay to the same stopped site."""
    sha = r"(sha256:[0-9a-f]{64})"
    number = r"(0|[1-9][0-9]{0,19})"
    frame = re.compile(" ".join(["RC_T121_FRAME", "(pending|verified)", number]
                                + [sha] * 3 + [number] * 6))
    stream = re.compile(" ".join(["RC_T121_STREAM", number, sha, sha, number, number]))
    rows = [line for line in transcript.splitlines() if "RC_T121_" in line]
    require(len(rows) == 3, "incomplete or repeated dashboard observations")
    frames = {}
    head = site["restarted"]
    for line, phase, expected, receipt in zip(
        rows[:2], ("pending", "verified"), (1, 0),
        (site["accepted_receipt"], verified), strict=True,
    ):
        match = frame.fullmatch(line)
        require(match is not None, "invalid dashboard observation")
        stage, sequence, authority, journal, actual, count, cost, attempts, projected, probes, reply = match.groups()
        require(stage == phase and int(sequence) == head["sequence"]
                and authority == head["state_root"] and receipt == actual and int(count) == expected,
                "dashboard did not preserve the accepted or verified operation")
        require(0 < int(cost) <= 256 * 1024 * 1024 - int(projected)
                and 0 < int(attempts) <= 65_536 - int(probes) and 0 < int(reply) < 2**64,
                "invalid dashboard read costs")
        frames[phase] = dict(sequence=int(sequence), authority=authority, standing=journal,
                             receipt=actual, unresolved=int(count), metadata_bytes=int(cost),
                             metadata_attempts=int(attempts), projection_bytes=int(projected),
                             projection_attempts=int(probes), mcp_brief_bytes=int(reply))
    match = stream.fullmatch(rows[2])
    require(match is not None, "missing live dashboard replay")
    sequence, pending, final, invalidated, recovered = match.groups()
    require(int(sequence) == head["sequence"] and pending == frames["pending"]["standing"]
            and final == frames["verified"]["standing"] and pending != final
            and site["accepted_receipt"] != verified, "dashboard replay changed the selected evidence")
    return dict(frames=frames, observations=["unknown", 1, "unavailable", 0],
                connections=1, invalidation_ms=int(invalidated), recovery_ms=int(recovered))


class OrientationRefusal(RuntimeError):
    """Safe to forward through the loopback test without argv, paths or private output."""

    def __init__(self, view, code, page):
        identity = page.get("errorId")
        if identity != "ERR-AGENT-CONTEXT-INCOMPLETE-001":
            identity = "UNCLASSIFIED"
        require(view in ("pulse", "brief"), "unexpected commissioning view")
        super().__init__(f"RC_T22_REFUSED orient {view} {code} {identity}")


class CommissioningRefusal(RuntimeError):
    """Forward only an expected quickstart identity, never the argument vector or message."""

    def __init__(self, code, page):
        identity = page.get("error_id") if isinstance(page, dict) else None
        if identity not in ("ERR-CLI-MALFORMED-VALUE-001", "ERR-QUICKSTART-IO-001",
                            "ERR-QUICKSTART-MODEL-001", "ERR-QUICKSTART-SECRET-001",
                            "ERR-QUICKSTART-EXISTS-001"):
            identity = "UNCLASSIFIED"
        super().__init__(f"RC_T22_REFUSED commission {code} {identity}")


def cli(bins, *args, success=True):
    result = subprocess.run(
        [bins / "fss", *args, "--json"], capture_output=True, timeout=30
    )
    require(b"FSS_SECRET_CANARY" not in result.stderr, "secret on stderr")
    if success and result.returncode and args[0] == "orient" and "--view" in args and result.stdout:
        raise OrientationRefusal(args[args.index("--view") + 1], result.returncode, checked(result.stdout))
    if success and result.returncode and args[0] == "quickstart" and result.stdout:
        raise CommissioningRefusal(result.returncode, checked(result.stdout))
    require(
        (result.returncode == 0) == success,
        f"unexpected {args[0]} exit {result.returncode}",
    )
    return checked(result.stdout)


def fingerprint(site):
    h = hashlib.sha256()
    for child in sorted(site.rglob("*")):
        require(not child.is_symlink(), "symlink in local fixture")
        h.update(str(child.relative_to(site)).encode() + b"\0")
        if child.is_file():
            h.update(hashlib.sha256(child.read_bytes()).digest())
    return h.hexdigest()


def probe_disclosure(bins, root):
    """Observe credential reads and connection attempts outside the probe."""
    site = root / "private-site"
    site.mkdir(mode=0o700)
    manifest = site / "site.json"
    doc = json.loads(Path("fixtures/site/manifest.v1.json").read_bytes())
    source = doc["sources"][0]
    doc["sources"] = [source]
    keys = [site / f"FSS_SECRET_CANARY_{i}" for i in range(2)]
    for key in keys:
        key.write_bytes(b"operator\nFSS_SECRET_CANARY_CONTENT\n")
        key.chmod(0o600)
        os.utime(key, ns=(0, key.stat().st_mtime_ns))
    auth = dict(credential_file=str(keys[0]), realm="FSS_SECRET_CANARY_REALM",
                legacy_md5=False, legacy_no_qop=False)
    args = ("site", "probe", "--manifest", manifest, "--source", source["source_id"],
            "--codec", "avc", "--timeout-ms", "500")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        port = listener.getsockname()[1]
        source.update(peer=f"127.0.0.1:{port}", authority=f"camera.test:{port}",
                      authentication=auth)
        manifest.write_text(json.dumps(doc))
        preview = cli(bins, *args)
        require(preview["schema"] == "fss.site_probe_preview.v1"
                and preview["authentication"]["credential_reference_redacted"] is True
                and "credential_file" not in preview["authentication"],
                "wrong credential audience")
        approved = (*args, "--approve", preview["approval"])
        rejected = 0
        redacted = 0
        for extra, code in [(("--output", "private"), b"ERR-CLI-MALFORMED-VALUE-001"),
                            (("private-view-179",), b"ERR-CLI-TRAILING-ARGUMENT-001")]:
            refused = subprocess.run([bins / "fss", *approved, *extra, "--json"],
                                     capture_output=True, timeout=10)
            require(refused.returncode == 2 and code in refused.stderr and not refused.stdout,
                    "unexpected private output or diagnostic admission")
            require(b"FSS_SECRET_CANARY" not in refused.stderr
                    and b"private-view-179" not in refused.stderr, "diagnostic disclosure")
            rejected += 1
            if len(extra) == 1:
                require(b"trailing argument `[redacted]`" in refused.stderr,
                        "argument redactor not reached")
                redacted += 1
        auth["credential_file"] = str(keys[1])
        manifest.write_text(json.dumps(doc))
        stale = cli(bins, *approved, success=False)
        require(stale["error_id"] == "ERR-SITE-PROBE-APPROVAL-001"
                and not stale["credential_access_attempted"] and not stale["connection_attempted"],
                "credential substitution did not invalidate approval")
        rejected += 1

        # Never admit either a projected document or a mixed manifest as input.
        auth["credential_file"] = str(keys[0])
        mixed = {**source, "authentication": {**auth, "credential_reference_redacted": True}}
        for invalid in (preview, {**doc, "schema": "fss.site_camera_manifest.v0"},
                        {**doc, "sources": [mixed]}):
            manifest.write_text(json.dumps(invalid))
            denial = cli(bins, *approved, success=False)
            require(denial["error_id"] == "ERR-SITE-SCHEMA-001", "wrong schema refusal")
            rejected += 1
        require(rejected == 6 and redacted == 1, "incomplete refusal checks")
        manifest.write_text(json.dumps(doc))
        require(all(key.stat().st_atime_ns == 0 for key in keys), "unexpected credential read")
        try:
            peer, _ = listener.accept()
        except BlockingIOError:
            pass
        else:
            peer.close()
            raise RuntimeError("unexpected probe connection")

        # Calibrate both witnesses with an approved connection. This loopback
        # listener never replies, so no RTSP session or receipt can be created.
        timeout = cli(bins, *approved, success=False)
        require(timeout["connection_attempted"] and timeout["credential_access_attempted"]
                and not timeout["receipt_issued"], "missing positive control")
        peer, _ = listener.accept()
        peer.close()
        require(keys[0].stat().st_atime_ns > 0 and keys[1].stat().st_atime_ns == 0,
                "credential read witness unavailable or wrong file read")
    return dict(public_previews=1, rejected_inputs=rejected, redacted_arguments=redacted, premature_reads=0,
                premature_connections=0, approved_connections=1, selected_credentials_read=1,
                generation=source["generation"], refusal=stale["error_id"])


def snapshot(bins, site, site_id="site:t31"):
    before = fingerprint(site)
    previous = None
    for _ in range(3):
        doctor = cli(bins, "doctor", "--root", site)
        status = cli(bins, "status", "--root", site)
        events = cli(bins, "query", "--target", "events", "--root", site)
        require(
            doctor["verdict"] == "healthy" and status["read_only"], "unhealthy root"
        )
        checks = {c["id"]: c for c in doctor["checks"]}
        layout, ledger = checks["deployment.layout"], checks["ledger.epochs"]
        a, b = status["anchor"], events["inputAnchor"]
        require(
            layout["format_version"] == 2
            and layout["site_lineage"]
            == a["site_lineage"]
            == b["deploymentId"]
            == site_id,
            "identity drift",
        )
        require(
            ledger["head_commit_sequence"]
            == a["commit_sequence"]
            == b["capsuleSequence"],
            "position drift",
        )
        require(
            ledger["evidence"]["state_root"] == a["state_root"] == b["authorityRoot"],
            "state drift",
        )
        require(previous is None or previous == status, "unstable inspection")
        previous = status
    require(before == fingerprint(site), "inspection wrote to deployment")
    return dict(
        children_sha256=before,
        sequence=a["commit_sequence"],
        state_root=a["state_root"],
    )


def start(bins, site, ticks, extra=()):
    return subprocess.Popen(
        [
            bins / "fss-daemon",
            "run",
            "--manifest",
            site / "site.json",
            *extra,
            "--once-ticks",
            str(ticks),
            "--tick-ms",
            "30",
            "--json",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def drain(proc):
    out, err = proc.communicate(timeout=45)
    require(proc.returncode == 0 and b"FSS_SECRET_CANARY" not in err, "daemon failed")
    stop = checked(out)
    require(
        stop["schema"] == "fss.daemon_shutdown.v1"
        and stop["active_tasks"] == stop["leaked_obligations"] == 0,
        "unclean drain",
    )
    return stop


def stop_child(proc):
    if proc.poll() is None:
        proc.kill()
    proc.communicate(timeout=10)


def lifecycle(bins, root):
    site = root / "lifecycle"
    states = []
    # Reserve an unused loopback endpoint. Never contact a real server.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        quick = cli(
            bins,
            "quickstart",
            f"rtsp://127.0.0.1:{sock.getsockname()[1]}/live",
            "--root",
            site,
            "--site",
            "site:t31",
            "--no-model",
        )
        require(quick["deployment_layout_initialized"], "commissioning failed")
        states.append(snapshot(bins, site))
        for interrupt in (False, True, False):
            offline = cli(bins, "site", "status", "--root", site, success=False)
            require(
                offline.get("error_id") == "ERR-DAEMON-OFFLINE-001",
                "missing stopped diagnostic",
            )
            proc = start(bins, site, 80)
            try:
                deadline = time.monotonic() + 12
                while proc.poll() is None and time.monotonic() < deadline:
                    live = subprocess.run(
                        [bins / "fss", "site", "status", "--root", site, "--json"],
                        capture_output=True,
                        timeout=5,
                    )
                    if live.returncode == 0:
                        break
                    time.sleep(0.05)
                else:
                    raise RuntimeError("no live observation")
                status = checked(live.stdout)
                require(
                    status["pid"] == proc.pid
                    and status["site_id"] == "site:t31"
                    and status["daemon_instance_id"] == f"daemon:site:t31:{proc.pid}",
                    "stale daemon identity",
                )
                if interrupt:
                    # Only the child started here on this disposable site.
                    proc.kill()
                    proc.communicate(timeout=10)
                    require(proc.returncode < 0, "missing interruption")
                    continue
                stop = drain(proc)
            finally:
                stop_child(proc)
            state = snapshot(bins, site)
            require(
                state["state_root"] == stop["state_root"]
                and state["sequence"] == stop["head_commit_sequence"],
                "shutdown drift",
            )
            states.append(state)
        cli(bins, "site", "status", "--root", site, success=False)
    return dict(
        snapshots=states,
        inspections=9,
        live=3,
        interrupted=1,
        clean_drains=2,
        active_tasks=0,
        leaked_obligations=0,
    )


AVC = "crates/fss-packet/tests/fixtures/avc/baseline.264"


def pictures(square):
    if not square:
        return re.split(b"\x00\x00\x00?\x01", Path(AVC).read_bytes())[1:7]
    # Independent 32x32 I_PCM control. Same syntax as avc_decode/tests.rs,
    # two by two macroblocks, IDR followed by four reference pictures.
    units = [bytes.fromhex("674d001ef292d00f08846580"), bytes.fromhex("68ce3c80")]
    for i, prefix in enumerate(
        ("6588840a0d00", "4188892834", "4188922834", "41889b2834", "4188a42834")
    ):
        block = bytes([64 + i]) * 256 + bytes([128]) * 128
        units.append(
            bytes.fromhex(prefix) + block + (b"\x0d\x00" + block) * 3 + b"\x80"
        )
    return units


def play(peer, url, units, *, refuse_setup=False):
    """A rejected SDP must close after DESCRIBE, before any SETUP bytes."""
    sps, pps = [base64.b64encode(unit).decode() for unit in units[:2]]
    sdp = (
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=fixture\r\nt=0 0\r\na=control:*\r\n"
        "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
        f"a=fmtp:96 packetization-mode=1;sprop-parameter-sets={sps},{pps}\r\n"
        "a=control:trackID=0\r\n"
    )
    for method, headers, body in [
        ("DESCRIBE", f"Content-Type: application/sdp\r\nContent-Base: {url}/\r\n", sdp),
        (
            "SETUP",
            "Session: local;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
            "",
        ),
        ("PLAY", "Session: local\r\n", ""),
    ]:
        data = b""
        while b"\r\n\r\n" not in data:
            part = peer.recv(4096)
            require(part and len(data) + len(part) <= 16384, "invalid RTSP request")
            data += part
        require(data.startswith(method.encode() + b" "), "unexpected RTSP method")
        require(data.index(b"\r\n\r\n") + 4 == len(data), "trailing RTSP request bytes")
        seq = re.search(rb"(?i)cseq: *([0-9]+)", data)[1].decode()
        peer.sendall(
            (
                f"RTSP/1.0 200 OK\r\nCSeq: {seq}\r\n{headers}"
                f"Content-Length: {len(body)}\r\n\r\n{body}"
            ).encode()
        )
        if refuse_setup:
            require(peer.recv(1) == b"", "camera attempted SETUP after mismatched SDP")
            return False
    return True


def disconnected(bins, site, sensor, extra=()):
    """A bound loopback socket reserves the peer but does not accept connections."""
    proc = start(bins, site, 100, extra)
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and proc.poll() is None:
            live = subprocess.run(
                [bins / "fss", "site", "status", "--root", site, "--json"],
                capture_output=True, timeout=5,
            )
            if live.returncode == 0:
                status = checked(live.stdout)
                (camera,) = status["cameras"]
                require(status["pid"] == proc.pid and camera["camera_id"] == sensor,
                        "wrong disconnected sensor")
                require(camera["frames_ingested"] == 0, "disconnected camera admitted a frame")
                if camera["reconnect_count"] > 0:
                    break
            time.sleep(0.05)
        else:
            raise RuntimeError("missing disconnected sample")
        health = cli(bins, "site", "status", "--root", site, "--camera", sensor)
        require(health["transport_state"] != "streaming", "connection called streaming")
        stop = drain(proc)
    finally:
        stop_child(proc)
    require(stop["coverage_gaps"] > 0 and stop["corroborated_events"] == 0,
            "missing disconnect gap or false corroboration")
    return stop


def commission_snapshot(bins, site, stop=None):
    state = snapshot(bins, site, "site:t32")
    status = cli(bins, "status", "--root", site)
    require(status["readiness"]["live_streaming"] == "not_claimed"
            and status["effects"]["operations"] == 0, "offline readiness or effect drift")
    samples = status["native_coverage"]
    if stop:
        require(state["state_root"] == stop["state_root"]
                and state["sequence"] == stop["head_commit_sequence"],
                "drain and offline inventory disagree")
        state.update(coverage_gaps=stop["coverage_gaps"], receipt=stop["receipt_digest"])
        require(len(samples) == 1, "missing or ambiguous historical transport sample")
        sample = samples[0]
        require(sample["sensor_id"] == "sensor:fixed" and sample["zone_id"] == "zone:entry"
                and sample["historical_status"] == "not_observable" and sample["active_gaps"] > 0
                and 0 < sample["commit_sequence"] <= state["sequence"]
                and sample["current_activity"] == "unknown", "historical gap or sensor drift")
        state["coverage_digest"] = sample["payload_digest"]
        for view in ("pulse", "brief"):
            page = cli(bins, "orient", "--root", site, "--view", view)
            check_gap(page, state, view == "pulse")
    else:
        require(not samples, "unobserved source has a transport sample")
    state.update(events=status["events"]["count"], operations=status["effects"]["operations"])
    return state


def check_gap(page, state, pulse=False):
    items = page["payload"]["contextPack"]["items"]
    require(any(item["kind"] == "epistemic_boundary" and "sensor:fixed" in item["content"]
                and "not_observable" in item["content"]
                and (pulse or state["coverage_digest"] in item["content"])
                for item in items), "bounded view lost historical gap")


def verify_pending_wire(observation, debt):
    """Rebuild the synthetic T22 Pulse independently, without logging caller text."""
    p = observation["pulse"]
    evidence = p["compact_commitment"]
    require(set(evidence) == {"basis", "decision", "payload", "sorted_json"}
            and all(re.fullmatch(r"sha256:[a-f0-9]{64}", d) for d in evidence.values()),
            "missing compact answer commitment")
    price = p["maximum"]
    size = price["document_bytes"]
    expected = dict(
        schema="fss.agent_response_compact_envelope.v1", wireProfile="compact_pulse",
        op="AOP-003", outcome="ok", principalId="principal:commission", view="AVIEW-001",
        contractBasisDigest=evidence["basis"], decisionFingerprint=evidence["decision"],
        payloadDigest=evidence["payload"], epistemicState="indeterminate", completeness="partial",
        anchor=dict(site="site:t32", epoch=0, seq=observation["sequence"], root=observation["state_root"]),
        coverageStatus="not_observable", absenceCertified=False,
        coverageGaps=["sensor:fixed zone:entry not_observable. Current activity unknown. "
                      + observation["coverage_digest"]],
        protectedWorlds=["world:site:unobserved-activity"], obligations=[debt],
        contradictions=[], indeterminate=[], warnings=[], affordances=["affordance:orient:reorient"],
        compressionReceipt=dict(digest=price["pack"], stop="target_budget", fullBytes=size,
                                protectedWorlds=1, contradictions=0, coverageGaps=1,
                                obligations=1, warnings=0, omittedClasses=4),
        hydration=dict(v=2, requires="--hydrate-compact --max-hydration-bytes", fullBytes=size,
                       estimatedTokens=(size + 3) // 4, answer=price["answer"], budgetTokens=300),
    )
    canonical = json.dumps(expected, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    require(len(canonical) == p["compact_document_bytes"] <= 1536
            and "sha256:" + hashlib.sha256(canonical).hexdigest() == evidence["sorted_json"],
            "compact facts, quote or byte price changed")


def verify_pulse_evidence(site, floors, verified):
    """Validate the retained RC-T104 observations independently of the camera process."""
    programs = site["binaries"]
    require(set(programs) == {"fss", "fss-daemon", "fss-mcp"}
            and len(set(programs.values())) == 3
            and all(re.fullmatch("[0-9a-f]{64}", value) for value in programs.values()),
            "missing executable identity")
    op = site["operation"]
    debt = "ob:standing:" + hashlib.sha256(op.encode()).hexdigest()[:32]
    warning = f"Obligation {debt} for operation {op} is pending."
    mandatory = {"context:affordance:affordance:orient:reorient",
                 "context:at-risk:sha256:" + hashlib.sha256(warning.encode()).hexdigest(),
                 "context:epistemic:claim:coverage:site", "context:frame:summary",
                 "context:world:world:site:unobserved-activity", "context:obligation:" + debt,
                 f"context:epistemic:claim:effect:{op}:local-state"}
    sha = r"sha256:[0-9a-f]{64}"
    require(re.fullmatch(r"op:standing:[0-9a-f]{32}", op)
            and all(re.fullmatch(sha, v) for v in (site["accepted_receipt"], verified))
            and site["accepted_receipt"] != verified, "missing journal transition")
    expected = {f"{stage}_{memory}" for stage in ("pending", "verified")
                for memory in ("loaded", "unavailable")}
    require(set(floors) == expected, "incomplete Pulse budgets")
    for f in floors.values():
        require(0 < (f["reference_bytes"] + 3) // 4 == f["tokens"] <= 300
                and f["pack_bytes"] >= f["reference_bytes"] and min(f["bytes"], f["files"]) > 0
                and all(re.fullmatch(sha, f[prefix + "pack"])
                        and re.fullmatch("compression:" + sha, f[prefix + "receipt"])
                        for prefix in ("", "inspected_")),
                "impossible context cost")
    for key in ("pack", "receipt"):
        require(len({f[prefix + key] for f in floors.values()
                     for prefix in ("", "inspected_")}) == 8,
                "stale journal, inspection scope or advisory identity")
    # The only additional Pulse field on this site is the inline uncertainty notice.
    notice = len(b" Advisory memory unavailable (no absence of harmful history).")
    for stage in ("pending", "verified"):
        loaded, unknown = floors[stage + "_loaded"], floors[stage + "_unavailable"]
        require(all(loaded[k] == unknown[k] for k in ("bytes", "files"))
                and all(loaded[k] + notice == unknown[k] for k in ("reference_bytes", "pack_bytes")),
                "missing or mispriced uncertainty about advisory history")
    require(floors["verified_loaded"]["tokens"] < floors["pending_loaded"]["tokens"]
            and floors["verified_loaded"]["bytes"] > floors["pending_loaded"]["bytes"],
            "no evidence of reconciliation in the context and journal prices")
    exits = dict(max=0, exact=0, short=5, over=2, compact=0, replay=0, under=5, foreign=5, brief=0)
    streamed, restarted = site["streamed"], site["restarted"]
    require(streamed["sequence"] < restarted["sequence"]
            and streamed["state_root"] != restarted["state_root"], "duplicate site observation")
    for observation in (streamed, restarted):
        p = observation["pulse"]
        require(p["historical_gap"] == observation["coverage_digest"] and p["unresolved"] == 1
                and p["refused"] == "ERR-AGENT-CONTEXT-INCOMPLETE-001"
                and p["foreign"] == "ERR-AGENT-SESSION-STALE-001"
                and p["over_cli"] == "ERR-CLI-MALFORMED-VALUE-001" and p["over_mcp"] == -32602
                and p["changed_inputs_refused"] == 4 and p["elapsed_ns"] > 0
                and p["peak_child_bytes_so_far"] > 0, "incomplete refusal or cost observations")
        rows = p["reads"]
        require(set(rows) == set(exits) and all(
            rows[k]["cli_exit"] == code and rows[k]["mcp_bytes"] > 0
            and (rows[k]["cli_bytes"] > 0) == (code != 2) for k, code in exits.items()),
            "missing or mislabelled CLI/MCP read")
        require(type(p["compact_document_bytes"]) is int
                and 0 < p["compact_document_bytes"] <= 1536
                and p["compact_document_bytes"] + 1 == rows["compact"]["cli_bytes"]
                and p["within_1536"] is True
                and min(p["read_bytes"], p["read_files"]) > 0
                and rows["max"]["cli_bytes"] == rows["replay"]["cli_bytes"],
                "unaccounted wire bytes")
        verify_pending_wire(observation, debt)
        require(all(p["maximum"][k] == p["exact"][k] for k in ("tokens", "components", "pack_bytes"))
                and all(p["maximum"][k] != p["exact"][k] for k in ("pack", "receipt", "answer")),
                "changed mandatory facts or replayed the wrong token budget")
        for label, price in [("max", p["maximum"]), ("exact", p["exact"])]:
            costs = price["components"]
            require(set(costs) == mandatory and min(costs.values()) > 0
                    and 120 < (sum(costs.values()) + 3) // 4 == price["tokens"] <= 300
                    and price["obligation"] == debt and price["observed_op_receipt"] == site["accepted_receipt"]
                    and price["authority"] == observation["state_root"]
                    and re.fullmatch(sha, price["answer"]) and re.fullmatch(sha, price["pack"])
                    and re.fullmatch("compression:" + sha, price["receipt"])
                    and price["document_bytes"] + 1 == rows[label]["cli_bytes"]
                    and 0 < price["receipt_bytes"] < price["document_bytes"],
                    "mispriced or unbound mandatory facts")
    pending = floors["pending_loaded"]
    exact = restarted["pulse"]["exact"]
    require(all(exact[k] == pending[k] for k in ("tokens", "pack_bytes", "pack", "receipt"))
            and sum(exact["components"].values()) == pending["reference_bytes"]
            and restarted["pulse"]["read_bytes"] == pending["bytes"]
            and restarted["pulse"]["read_files"] == pending["files"],
            "independent Rust reader and restarted deployment disagree")


def commissioning_watch(bins, site):
    def agent(*args):
        return cli(bins, *args, "--principal", "principal:commission", "--root", site)

    def opened():
        return agent("session", "open", "--mission", "Review commissioning",
                     "--objective", "Check retained gaps", "--budget-tokens", "100000")

    watch = opened()
    since = next(p for p in watch["proofPointers"] if p.startswith("anchor:"))
    transfer = opened()
    handoff = agent("session", "handoff", "--session", transfer["sessionId"],
                    "--note", "Check the camera after restart")
    args = ("follow", "--session", watch["sessionId"], "--since", since,
            "--view", "brief", "--subscription", "commission", "--max-entries", "64")
    pending = agent(*args)
    token = pending["continuation"]
    require(token.startswith("continuation:follow-ack:"), "missing subscription receipt")

    def check(state, *, standing_obligation=None):
        if standing_obligation is not None:
            # A new, independently ordered alert history invalidates both bases.
            # Neither the retry nor its ACK may advance the old subscription.
            scope = ("--principal", "principal:commission", "--root", site)
            ack = token.removeprefix("continuation:follow-ack:")
            for extra in ((), ("--acknowledge", ack)):
                stale = cli(bins, *args, *extra, *scope, success=False)
                require(stale["errorId"] == "ERR-AGENT-FOLLOW-ANCHOR-UNKNOWN-001"
                        and stale["resnapshotRequired"] and not stale.get("continuation"),
                        "stale standing cursor advanced or no resnapshot required")
            stale = cli(bins, "session", "resume", "--handoff",
                        handoff["payload"]["handoffId"], *scope, success=False)
            require(stale["errorId"] == "ERR-AGENT-HANDOFF-INVALID-001",
                    "pre-alert handoff admitted a different journal")
            current = opened()
            fresh = agent("session", "handoff", "--session", current["sessionId"],
                          "--note", "Reconcile the outstanding notification")
            resume = agent("session", "resume", "--handoff", fresh["payload"]["handoffId"])
            require(resume["payload"]["anchor"]["authorityRoot"] == state["state_root"]
                    and resume["payload"]["obligations"] == [standing_obligation],
                    "successor lost the pending notification")
            check_gap(resume, state)
            state["standing_resnapshot"] = True
            state["handoff_sequence"] = resume["payload"]["anchor"]["capsuleSequence"]
            return
        retry = agent(*args)
        require(retry["continuation"] == token and retry["payload"] == pending["payload"],
                "unacknowledged page changed")
        previous = watch["payload"]["anchor"]["capsuleSequence"]
        for position in range(previous + 1, state["sequence"] + 1):
            receipt = retry["continuation"].removeprefix("continuation:follow-ack:")
            retry = agent(*args, "--acknowledge", receipt)
            page = retry["payload"]
            require(page["resultAnchor"]["capsuleSequence"] == position,
                    "follow skipped an adjacent transition")
        require(any(state["coverage_digest"] in cell["value"]
                    and state["coverage_digest"] in cell["supportingEvidence"]
                    and cell["knowledgeState"] == "not_observable"
                    for cell in page["changedCells"]), "follow lost gap")
        state["follow_steps"] = state["sequence"] - previous
        state["follow_digest"] = state["coverage_digest"]

        resume = agent("session", "resume", "--handoff", handoff["payload"]["handoffId"])
        payload = resume["payload"]
        require(payload["previousAnchor"] == transfer["payload"]["anchor"]
                and payload["anchor"]["capsuleSequence"] == state["sequence"]
                and payload["anchor"]["authorityRoot"] == state["state_root"],
                "handoff failed to revalidate the exact anchor")
        check_gap(resume, state)
        state["handoff_sequence"] = payload["anchor"]["capsuleSequence"]
    return check


def check_bootstrap_custody(bins, site, replica, expected):
    """Read the two physical journals of this stopped, synthetic, no-secret site."""
    def inspect(root, command):
        proc = subprocess.run(
            [bins / "fss-daemon", command, "--root", root, "--site-id", "site:t32", "--json"],
            capture_output=True, timeout=30,
        )
        require(not proc.stderr, "unexpected offline journal diagnostic")
        return proc.returncode, checked(proc.stdout)

    def source_head(command, automatic):
        code, doc = inspect(site, command)
        require(code == 0 and doc["schema"] == f"fss.daemon_{command.replace('-', '_')}.v1"
                and doc["deployment_id"] == "site:t32" and doc["head_sequence"] == 1
                and re.fullmatch(r"sha256:[a-f0-9]{64}", doc["head_root"])
                and doc["total_entries"] == doc["omitted_entries"] == 0
                and doc["entries"] == [] and doc[automatic] is False,
                "expected a readable bootstrap journal with no actions")
        return doc["head_root"]

    commands = {"control-history": "automatic_replay", "notification-outbox": "automatic_dispatch"}
    heads = {k: source_head(k, field) for k, field in commands.items()}
    require(len(set(heads.values())) == 2 and fingerprint(site) == expected
            and not (site / "vault").exists(), "unexpected shared head, source change or vault")
    # A file copy can reproduce the ledger but cannot inherit a physical writer's pin.
    # Never launch its manifest. Both inspections explicitly name the copy.
    shutil.copytree(site, replica, symlinks=True)
    require(fingerprint(replica) == expected, "copied inventory drift")
    refusal = "ERR-OP-RECONCILIATION-REQUIRED-001"
    for command, field in commands.items():
        code, doc = inspect(replica, command)
        require(code == 1 and doc["schema"] == "fss.daemon_error.v1"
                and doc["error_id"] == refusal
                and "effect journal physical namespace changed" in doc["reason"],
                "copied journal took over or refused for the wrong reason")
        require(source_head(command, field) == heads[command], "original journal changed")
    require(fingerprint(site) == fingerprint(replica) == expected, "inspection changed custody")
    return dict(source_heads=heads, copied_namespace_refused=list(commands), error_id=refusal)


def commissioned_directory(bins, directory):
    """The daemon must not resolve a commissioned destination against its caller's cwd."""
    programs = commissioning_binaries(bins)
    setup = directory / "setup"
    other = directory / "other"
    setup.mkdir(parents=True)
    other.mkdir()
    # Spaces, quoting and XML escapes must survive both service renderers.
    site = setup / "O'Reilly & Δ"
    manifest = site / "site.json"
    with socket.socket() as peer:
        # Bound but never listening. No server can answer or consume an alert.
        peer.bind(("127.0.0.1", 0))
        url = f"rtsp://127.0.0.1:{peer.getsockname()[1]}/never"
        setup_command = [
            bins / "fss", "quickstart", url, "--root", "./" + site.name, "--site", "site:t32",
            "--camera-id", "sensor:fixed", "--no-model", "--systemd", "--launchd",
        ]
        setup_result = subprocess.run(
            [*setup_command, "--json"],
            cwd=setup, capture_output=True, check=True, timeout=30,
        )
        first = checked(setup_result.stdout)
        raw = manifest.read_bytes()
        require(first["commissioning"]["publication"] == "initialized"
                and Path(first["manifest_path"]) == manifest.resolve()
                and Path(first["layout_path"]) == site.resolve() / "LAYOUT"
                and Path(first["systemd_unit"]) == site.resolve() / "fss-daemon.service"
                and Path(first["launchd_plist"]) == site.resolve() / "com.fss.daemon.plist"
                and Path(checked(raw)["deployment_root"]) == site.resolve(),
                "quickstart did not bind its absolute destination")
        dest, config = str(site.resolve()), str(manifest.resolve())
        expected = ["/usr/local/bin/fss-daemon", "run", "--manifest", config,
                    "--root", dest, "--sensor-health", "conservative-v1"]
        plist = plistlib.loads(Path(first["launchd_plist"]).read_bytes())
        require(plist["ProgramArguments"] == expected and plist["WorkingDirectory"] == dest,
                "launchd service targets another site")
        unit = Path(first["systemd_unit"]).read_text().splitlines()
        (command,) = [line.removeprefix("ExecStart=") for line in unit if line.startswith("ExecStart=")]
        # No service installation or evaluation of the rendered commands.
        require(shlex.split(command) == [s.replace("%", "%%").replace("$", "$$") for s in expected]
                and "WorkingDirectory=" + dest.replace("%", "%%") in unit,
                "systemd service targets another site")
        retry = subprocess.run([*setup_command, "--force"], cwd=setup,
                               capture_output=True, check=True, timeout=30)
        hints = retry.stdout.decode().partition("Next steps:")[2].splitlines()
        require([shlex.split("fss " + s.partition("fss ")[2]) for s in hints if "fss " in s] == [
            ["fss", "doctor", "--root", dest, "--json"],
            ["fss", "site", "validate", "--manifest", config, "--json"],
            ["fss", "site", "run", "--manifest", config, "--root", dest],
            ["fss", "session", "open", "--root", dest, "--mission", "Monitor site",
             "--objective", "Inspect status", "--json"],
        ], "quickstart hint arguments changed")
        initial = commission_snapshot(bins, site)
        daemon = subprocess.run(
            [bins / "fss-daemon", "run", "--manifest", manifest.resolve(), "--once-ticks",
             "2", "--tick-ms", "20", "--json"],
            cwd=other, capture_output=True, timeout=45,
        )
        require(daemon.returncode == 0 and b"FSS_SECRET_CANARY" not in daemon.stderr,
                "daemon failed after changing directory")
        stop = checked(daemon.stdout)
        require(stop["schema"] == "fss.daemon_shutdown.v1"
                and stop["active_tasks"] == stop["leaked_obligations"] == 0
                and stop["coverage_gaps"] > 0 and not any(other.iterdir()),
                "unexpected second root, missing gap or unclean drain")
        final = commission_snapshot(bins, site, stop)
        custody = check_bootstrap_custody(bins, site, directory / "copy", final["children_sha256"])
        require(final["sequence"] > initial["sequence"] and final["events"] == 0
                and raw == manifest.read_bytes() and programs == commissioning_binaries(bins),
                "changed manifest, executables or incorrect history")
    return dict(binaries=programs, original=initial, launched_elsewhere=final, custody=custody,
                service_arguments_verified=["launchd", "systemd"], services_started=0,
                manifest_sha256=hashlib.sha256(raw).hexdigest(), files_in_other_directory=0)


def geometry(bins, site, dimensions, model, sensor="sensor:fixed", square=False, commission=False):
    units = pictures(square)
    expected = [32, 32] if square else [160, 128]
    declared = list(map(int, dimensions.split("x"))) if dimensions else [32, 32]
    admitted = declared == expected
    model_path = Path("models/yolox-nano/yolox_nano.fmpk").resolve()
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(12)
        url = f"rtsp://127.0.0.1:{server.getsockname()[1]}/live"
        request = (
            "quickstart",
            url,
            "--root",
            site,
            "--site",
            "site:t32",
            "--camera-id",
            sensor,
            *(["--dimensions", dimensions] if dimensions else []),
            *(["--model", model_path] if model else ["--no-model"]),
        )
        quick = cli(bins, *request)
        require(
            quick["sensor_id"] == sensor
            and quick["registered_dimensions"] == declared
            and quick["dimension_basis"]
            == ("declared" if dimensions else "unresolved"),
            "binding drift",
        )
        cli(bins, "site", "validate", "--manifest", site / "site.json")
        proof = {}
        if commission:
            stages = quick["commissioning"]
            require(stages["publication"] == "initialized" and stages["model"] == "pinned"
                    and stages["alert"] == "disabled" and not stages["dispatch_attempted"]
                    and all(stages[k] == "unknown" for k in
                            ("streaming", "decoded", "retained", "observed", "verified")),
                    "commissioning promoted a configuration")
            require(quick["detector_model"]["sha256"] == "sha256:" +
                    hashlib.sha256(model_path.read_bytes()).hexdigest(), "detector pin drift")
            initial = commission_snapshot(bins, site)
            retry = cli(bins, *request, "--force")
            require(retry["commissioning"]["publication"] == "verified_existing"
                    and retry["daemon_manifest_digest"] == quick["daemon_manifest_digest"]
                    and fingerprint(site) == initial["children_sha256"], "duplicate changed site")
            review = commissioning_watch(bins, site)
            stopped = disconnected(bins, site, sensor)
            offline = commission_snapshot(bins, site, stopped)
            require(offline["events"] == 0, "false event from disconnected camera")
            review(offline)
            review = commissioning_watch(bins, site)
            proof.update(initial=initial, disconnected=offline, generation=stages["generation"])
        server.listen(1)
        proc = start(bins, site, 100)
        try:
            peer, _ = server.accept()
            with peer:
                peer.settimeout(5)
                server.close()
                played = play(peer, url, units, refuse_setup=not admitted)
                require(played == admitted, "wrong geometry decision at DESCRIBE")
                packets = 0
                first = 3 if square else 4
                for i, unit in enumerate([units[0]] + units if played else []):
                    picture = unit[0] & 31 in (1, 5)
                    packet = (
                        struct.pack(
                            "!BBHII",
                            128,
                            224 if picture else 96,
                            i,
                            max(0, i - first) * 3600,
                            7,
                        )
                        + unit
                    )
                    try:
                        peer.sendall(b"$\x00" + struct.pack("!H", len(packet)) + packet)
                    except (ConnectionResetError, BrokenPipeError):
                        break
                    packets += 1
                    time.sleep(0.04)
                require(packets >= first + 1 if played else packets == 0,
                        "picture count differs from geometry disposition")
                deadline = time.monotonic() + 6
                while True:
                    live = cli(bins, "site", "status", "--root", site)
                    (camera,) = live["cameras"]
                    require(live["pid"] == proc.pid and camera["camera_id"] == sensor,
                            "misrouted stream")
                    frames = camera["frames_ingested"]
                    if (
                        frames
                        or camera["reconnect_count"]
                        or time.monotonic() >= deadline
                    ):
                        break
                    time.sleep(0.04)
                require((frames > 0) == admitted, "wrong frame disposition")
                require(admitted or camera["reconnect_count"] > 0, "missing backoff")
                health = cli(bins, "site", "status", "--root", site, "--camera", sensor)
                require(
                    health["camera_id"] == sensor and health["stream_generation"] > 0,
                    "missing stream identity",
                )
                require(
                    admitted or health["transport_state"] != "streaming",
                    "incorrect live claim",
                )
                stale = cli(
                    bins,
                    "site",
                    "status",
                    "--root",
                    site,
                    "--camera",
                    "sensor:stale",
                    success=False,
                )
                require(
                    stale.get("error_id") == "ERR-DAEMON-UNKNOWN-CAMERA-001",
                    "missing selector refusal",
                )
            stop = drain(proc)
        finally:
            stop_child(proc)
    require(stop["coverage_gaps"] > 0, "missing disconnect gap")
    if not admitted:
        offline = cli(bins, "status", "--root", site)
        sample, = offline["native_coverage"]
        require(sample["sensor_id"] == sensor and sample["historical_status"] == "not_observable"
                and sample["current_activity"] == "unknown" and sample["active_gaps"] > 0
                and offline["events"]["count"] == offline["effects"]["operations"] == 0
                and stop["corroborated_events"] == 0, "SDP refusal lost gap or produced activity")
        proof.update(refusal_after="DESCRIBE", gap_digest=sample["payload_digest"])
    if commission:
        final = commission_snapshot(bins, site, stop)
        review(final)
        require(final["sequence"] > proof["disconnected"]["sequence"] > proof["initial"]["sequence"],
                "missing independent ledger transitions")
        proof["after_stream"] = final
    return dict(
        **proof,
        sensor=sensor,
        stream_generation=health["stream_generation"],
        stale_selector_error=stale["error_id"],
        dimensions=dimensions,
        play=played,
        reconnects=camera["reconnect_count"],
        frames=frames,
        admission_expected=admitted,
        packets=packets,
        coverage_gaps=stop["coverage_gaps"],
        active_tasks=0,
        leaked_obligations=0,
        manifest=quick["daemon_manifest_digest"],
        source_sha256=hashlib.sha256(b"".join(units)).hexdigest(),
        model_sha256=hashlib.sha256(model_path.read_bytes()).hexdigest()
        if model
        else None,
    )
