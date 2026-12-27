"""Bounded local regression runs on a git archive. Test programs only, no external endpoints."""

import argparse
from functools import partial
import hashlib
import json
import os
import pathlib
import platform
import re
import resource
import subprocess
import sys
import tempfile
import time

import rc_site


def output(program, *args):
    if program not in ("git", "cargo", "rustc", "python3"):
        raise ValueError("unexpected contract tool")
    return subprocess.check_output([program, *args], text=True).strip()


parser = argparse.ArgumentParser(allow_abbrev=False)
parser.add_argument("suite", choices=tuple(f"t{i}" for i in (17, 20, *range(22, 34), 37, 38, 42)))
parser.add_argument("revision", nargs="?", default="HEAD")
arguments = parser.parse_args()
suite = arguments.suite
script = f"scripts/e2e/rc_{suite}_contract.sh"
source = output(
    "git",
    "rev-parse",
    "--verify",
    "--end-of-options",
    arguments.revision + "^{}",
)
tree = output("git", "rev-parse", "--verify", source + "^{tree}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


T22_REFUSAL = re.compile(
    r"RC_T121_REFUSED (?:pending|verified) [0-9]{1,10}|"
    r"RC_T22_REFUSED (?:executable_set_changed|"
    r"orient (?:pulse|brief) -?[1-9][0-9]{0,9} (?:ERR-AGENT-CONTEXT-INCOMPLETE-001|UNCLASSIFIED)|"
    r"commission -?[1-9][0-9]{0,9} (?:ERR-CLI-MALFORMED-VALUE-001|"
    r"ERR-QUICKSTART-(?:IO|MODEL|SECRET|EXISTS)-001|UNCLASSIFIED)|"
    r"(?:inputs|disconnected|receiver|evidence|pricing|restart|resumed|recovery) -?[1-9][0-9]{0,9} UNCLASSIFIED)"
)


def record_command_failure(record, error):
    """Retain a bounded diagnosis, never the command, endpoint or raw child output."""
    record["exit"] = error.returncode
    log = error.stdout if isinstance(error.stdout, bytes) else b""
    record["failure"] = (
        "offline_dependency"
        if b"no matching package named" in log or b"failed to download" in log
        else "command_failed"
    )
    if suite == "t22":
        reasons = [line for line in log.decode(errors="replace").splitlines()
                   if T22_REFUSAL.fullmatch(line)]
        if len(reasons) == 1:
            record["receiver_refusal"] = reasons[0]


def stage_record(name):
    return dict(
        case=name,
        tree=tree,
        seed=0,
        expected="pass",
        observed="fail",
        exit=1,
        replay=script + " " + source,
        **basis,
    )


def publish_stage(record, started):
    record["elapsed_ms"] = (time.monotonic_ns() - started) // 1000000
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    record["peak_child_bytes_so_far"] = usage.ru_maxrss * (
        1 if sys.platform == "darwin" else 1024
    )
    print(json.dumps(record, sort_keys=True), flush=True)


def stage(name, run):
    started = time.monotonic_ns()
    record = stage_record(name)
    try:
        record.update(run())
        record.update(observed="pass", exit=0)
    except RuntimeError as exc:
        if suite == "t28" and re.fullmatch(
            r"first difference in (?:batches\.txt|opportunities\.jsonl) at row \d+", str(exc)
        ):
            record["first_difference"] = str(exc)
        raise
    except subprocess.TimeoutExpired as exc:
        record.update(failure="timeout", timeout_seconds=exc.timeout)
        if suite == "t38":
            # TimeoutExpired includes argv, even for deliberate refusal inputs.
            raise RuntimeError("probe contract timeout") from None
        raise
    except subprocess.CalledProcessError as exc:
        record_command_failure(record, exc)
        raise
    finally:
        publish_stage(record, started)


def cargo(action, *args, required=(), child_umask=-1):
    cmd = ["cargo", action, "--locked", "--offline", *args]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=3600,
        umask=child_umask,
    )
    transcript = proc.stdout.decode(errors="replace")
    require(
        "GEMINI_LIVE_KEY_CANARY_987654" not in transcript
        and "FSS_SECRET_CANARY" not in transcript
        and (suite != "t38" or not any(marker in transcript for marker in (
            "VIT003_CANARY_", "CANARY-WP180-", "PRIVATE_CREDENTIAL_PATH_CANARY",
            "private-view-179", "private-operator-realm",
        ))),
        "secret in cargo output",
    )
    if proc.returncode:
        # Cargo output can include test inputs. Report locations and identities only.
        for line in transcript.splitlines():
            if re.match(
                r"^(error\[E\d+\]| +--> crates/|test [\w:]+ \.\.\. FAILED)", line
            ) or (suite == "t22" and T22_REFUSAL.fullmatch(line)):
                print(line[:200], file=sys.stderr)
        proc.check_returncode()
    if action == "test" and "--no-run" not in args:
        require(
            "test result: ok." in transcript
            and "test result: FAILED" not in transcript,
            "missing or failing test result",
        )
    for case in required:
        require(
            re.search(
                r"(?m)^test (?:\w+::)*" + re.escape(case) + r" \.\.\. ok$", transcript
            ),
            "missing passing test " + case,
        )
    result = dict(
        command=" ".join(cmd),
        required=required,
        transcript_sha256=digest(proc.stdout),
        tests_passed=sum(
            int(n) for n in re.findall(r"test result: ok[.] (\d+) passed", transcript)
        ),
    )
    check_commissioning(args, transcript, required, result)
    check_pulse(args, transcript, result)
    if suite == "t26" and "storage_retention_restart_contract" in args:
        result["drains"] = drain_costs(transcript)
    if suite == "t26" and "mcp_14_ops_adversarial_e2e" in args:
        result.update(reader_costs(transcript))
    check_pose_prices(args, transcript, result)
    return result


def check_commissioning(args, transcript, required, result):
    if suite == "t22" and "commissioning_alert_contract" in args:
        rc_site.verify_commissioning_results(transcript, required)
        reports = re.findall(r"(?m)^RC_T22_SITE (\{[^\n]+\})$", transcript)
        terminal = re.findall(r"(?m)^RC_T22_VERIFIED (\d+) (sha256:[a-f0-9]{64}) "
                              r"(sha256:[a-f0-9]{64}) (sha256:[a-f0-9]{64})$", transcript)
        require(len(reports) == len(terminal) == 1, "missing signed site or terminal receipt")
        site = json.loads(reports[0])
        require(site["binaries"] == rc_site.commissioning_binaries(bins),
                "receiver used different executables")
        require(site["model_sha256"] == basis["model_pin_sha256"]
                and site["sensor"] == basis["sensor"] and site["frames"] > 0
                and site["disconnected"]["sequence"] < int(terminal[0][0])
                <= site["streamed"]["sequence"] < site["restarted"]["sequence"],
                "event or source outside the tested history")
        require(not any(word in reports[0] for word in
                        ("https://", "rtsp://", "passphrase", "signature", "secret", "body")),
                "unsafe fixture result")
        sequence, permit, request, verified = terminal[0]
        recovery = site["recovery"]
        require(recovery["receipt"] == site["accepted_receipt"] != verified
                and recovery["unresolved"] == 1 and recovery["dispatch_authorized"] is False
                and recovery["sequence"] == site["restarted"]["sequence"] + 1
                and all(type(recovery[k]) is int and recovery[k] > 0
                        for k in ("manifest_bytes", "payload_bytes", "first_query_us"))
                and all(re.fullmatch(r"sha256:[a-f0-9]{64}", recovery[k])
                        for k in ("manifest", "history", "fence", "receipt")),
                "cold recovery lost or acted on the pending delivery")
        samples = re.findall(
            r"(?m)^RC_T104_FLOOR (pending|verified) (loaded|unavailable) "
            r"(\d+) (\d+) (\d+) (\d+) (\d+) (sha256:[0-9a-f]{64}) (compression:sha256:[0-9a-f]{64}) "
            r"(sha256:[0-9a-f]{64}) (compression:sha256:[0-9a-f]{64})$",
            transcript,
        )
        require(len(samples) == transcript.count("RC_T104_FLOOR ") == 4, "missing or duplicate measurement")
        floors = {f"{phase}_{history}": dict(tokens=int(tokens), reference_bytes=int(cost),
                  pack_bytes=int(encoded), bytes=int(size), files=int(files), pack=pack, receipt=receipt,
                  inspected_pack=full_pack, inspected_receipt=full_receipt)
                  for phase, history, tokens, cost, encoded, size, files, pack, receipt,
                  full_pack, full_receipt in samples}
        rc_site.verify_pulse_evidence(site, floors, verified)
        if "FSS_RC_T121_CHROMIUM" in os.environ:
            require(basis["dashboard_inputs"] == dashboard_inputs(), "dashboard input changed")
            result["dashboard"] = rc_site.dashboard_observations(transcript, site, verified)
        else:
            require("RC_T121_" not in transcript, "unexpected browser observations")
        if os.environ.get("FSS_RC_T73_WIDTHS") == "1":
            # Load the read-only verifier from the selected archive, just as
            # the commissioning test does for its two private reader peers.
            sys.path.insert(0, str(src / "scripts/e2e"))
            import rc_pulse_report
            rows = rc_pulse_report.extract(transcript)
            result.update(pulse_widths=rc_pulse_report.widths(rows, site, floors, verified),
                          pulse_width_rows=rows)
        result.update(site=site, event_sequence=int(sequence), permit_digest=permit,
                      request_digest=request, verified_receipt=verified,
                      pulse_limits=floors,
                      compact_pulse_within_1536=all(site[k]["pulse"]["within_1536"]
                                                    for k in ("streamed", "restarted")),
                      same_site_alert_chain=True, corroborated=False,
                      external_sends=0, local_deliveries=1, outstanding_obligations=0)


def dashboard_inputs():
    browser = pathlib.Path(os.environ["FSS_RC_T121_CHROMIUM"])
    require(browser.is_absolute() and browser.is_file() and os.access(browser, os.X_OK),
            "expected an absolute test Chromium executable")
    inputs = {name: digest(pathlib.Path(name).read_bytes()) for name in (
        "tests/test_dashboard_browser.py", "tests/test_dashboard_http.py",
    )}
    with browser.open("rb") as binary:
        inputs["chromium"] = hashlib.file_digest(binary, "sha256").hexdigest()
    return inputs


def check_pulse(args, transcript, result):
    if suite == "t25" and "mcp_full_rehearsal_contract" in args:
        # Only numeric prices and registered operation identities leave the child.
        names = (
            "pulse_tokens", "receipt_bytes", "payload_bytes", "envelope_bytes",
            "stdout_bytes", "hydration_handles", "quoted_hydration_tokens",
            "one_retry_stdout_bytes", "resume_stdout_bytes", "brief_tokens",
            "schema_epoch", "policy_epoch",
        )
        rows = re.findall(r"^PULSE_COST ((?:[0-9]+ ){11}[0-9]+)$", transcript, re.M)
        require(len(rows) == 1, "missing or ambiguous Pulse measurements")
        prices = dict(zip(names, map(int, rows[0].split()), strict=True))
        require(all(prices.values()) and prices["pulse_tokens"] <= 300
                and prices["receipt_bytes"] < prices["payload_bytes"]
                < prices["envelope_bytes"] < prices["stdout_bytes"], "invalid prices")
        operations = sorted(re.findall(
            r'^.*"aop":"(AOP-[0-9]{3})","tool":"\w+","outcome":"ok","verdict":"valid"\}$',
            transcript, re.M,
        ))
        require(operations == [f"AOP-{i:03}" for i in range(1, 15)], "incomplete rehearsal")
        result.update(prices, operations=operations, explicit_retries=1,
                      model_generation=None, calibration_generation=None)


def check_pose_prices(args, transcript, result):
    if suite == "t37" and "site_calibration_cli_contract" in args:
        rows = re.findall(r"^POSE_COST (AVIEW-\d{3}) (\d+) (\d+)$", transcript, re.M)
        views = json.loads(pathlib.Path("architecture/agent_views.json").read_bytes())["views"]
        require(len(rows) == len(views) == 8, "missing pose boundary")
        prices = []
        for (name, cost, maximum), view in zip(rows, views, strict=True):
            require(name == view["id"] and int(maximum) == view["maximumTokens"]
                    and int(cost) > 1, "unregistered view budget")
            prices.append(dict(view=name, minimum=int(cost), maximum=int(maximum),
                               fits=int(cost) <= int(maximum)))
        result["adopted_brief_reprojection"] = prices
        direct = re.findall(r"^POSE_DIRECT (AVIEW-\d{3}) (admitted|refused) (\d+)$", transcript, re.M)
        allowed = [v for v in views if v["name"] in {"pulse", "brief", "epistemic_map"}]
        require(len(direct) == len(allowed) == 3, "missing direct orientation")
        responses = []
        for (name, decision, count), view in zip(direct, allowed, strict=True):
            require(name == view["id"] and 0 < int(count) <= view["maximumTokens"],
                    "invalid direct view or token count")
            if decision == "refused":
                require(view["name"] == "pulse" and int(count) == view["maximumTokens"],
                        "unexpected orientation refusal")
            metric = "budget_tokens" if decision == "refused" else "context_tokens"
            responses.append({"view": name, "decision": decision, metric: int(count)})
        result["direct_orientation"] = responses


def drain_costs(transcript):
    drains = re.findall(r"^DRAIN_COST (\d+) (\d+) (\d+) (\d+) ([01])$", transcript, re.M)
    pins = re.findall(
        r"^PIN_COST (\d+) (\w+) (\d+) (\d+) (\d+) (\d+) ([01]) (\d+)$", transcript, re.M
    )
    phases = ["pin_a", "pin_b", "cancel", "drain", "reopen", "release_a"]
    require(len(drains) == 2 and len(pins) == 2 * len(phases), "missing drain measurements")
    results = []
    for row, (payload, blocked) in zip(drains, [(2097152, True), (1835008, False)], strict=True):
        size, used, floor, cap, paused = map(int, row)
        require(size == payload and cap == 4194304 and bool(paused) == blocked
                and (floor >= cap) == blocked, "wrong held quota")
        rows = [r for r in pins if int(r[0]) == size]
        require([r[1] for r in rows] == phases, "missing hold transition")
        transitions = []
        for _, phase, *costs in rows:
            sequence, a, b, ring, stopped, elapsed = map(int, costs)
            require((a > 0) == (phase != "release_a") and (b > 0) == (phase != "pin_a")
                    and bool(stopped) == (blocked and phase not in ("pin_a", "release_a"))
                    and ring >= a + b and elapsed > 0, "unexpected hold lifecycle")
            transitions.append(dict(phase=phase, sequence=sequence, a_held_bytes=a,
                                    b_held_bytes=b, ring_bytes=ring, blocked=bool(stopped),
                                    elapsed_ns=elapsed))
        results.append(dict(payload_bytes=payload, before_drain_bytes=used, pinned_bytes=floor,
                            cap_bytes=cap, blocked=blocked, transitions=transitions))
    return results


def reader_costs(transcript):
    rows = re.findall(r"^READER_COST (\d+) ([01]) (\d+) (\d+) (\d+\.\d+) (\d+)$", transcript, re.M)
    require(len(rows) == 2, "missing paired reader measurements")
    readers = []
    for row, (payload, blocked) in zip(rows, [(51100, True), (24000, False)], strict=True):
        size, paused, peak, rpcs, tail, drain = row
        require(int(size) == payload and bool(int(paused)) == blocked and int(rpcs) == 24
                and (int(peak) >= 4194304) == blocked, "unmatched camera pressure")
        readers.append(dict(payload_bytes=payload, blocked=blocked, peak_ring_bytes=int(peak),
                            rpcs=int(rpcs), p99_ms=float(tail), drain_ms=int(drain)))
    stress = re.findall(
        r"^METRIC mcp_stress rpcs=(\d+) peak_ring_bytes=(\d+) verified_batches=(\d+) "
        r"corroborated=(\d+) p99_ms=(\d+\.\d+)$", transcript, re.M,
    )
    require(len(stress) == 1, "missing scenario 3 measurements")
    count, peak, batches, events, tail = stress[0]
    require(int(count) == 104 and 0 < int(peak) < 4194304 and int(batches) > 0
            and int(events) > 0 and float(tail) < 15, "scenario 3 outside budget")
    return dict(readers=readers, rpcs=int(count), peak_ring_bytes=int(peak),
                verified_batches=int(batches), corroborated=int(events), p99_ms=float(tail))


def build():
    result = cargo("build", *(word for name in names for word in ("--bin", name)))
    result["binaries"] = {name: digest((bins / name).read_bytes()) for name in names}
    return result


def libraries():
    result = cargo("test", "--workspace", "--lib", "--no-run")
    metadata = json.loads(
        output(
            "cargo",
            "metadata",
            "--locked",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
        )
    )
    result["libraries"] = sorted(
        p["name"]
        for p in metadata["packages"]
        if any("lib" in t["kind"] for t in p["targets"])
    )
    require(result["libraries"], "empty library inventory")
    return result


def tests(package, target, cases):
    filters = [] if target[0] == "--test" else list(cases)
    return cargo(
        "test",
        "-p",
        package,
        *target,
        "--",
        *filters,
        "--test-threads=1",
        required=cases,
    )


def retained_contract(name, package, target, cases, *, release=False, binary=False):
    """Require each named Rust assertion, even when a filter matches zero tests."""
    target_flag = "--bin" if binary else "--test"
    stage(name, partial(
        cargo, "test", *(["--release"] if release else []), "-p", package,
        *([target_flag, target] if target else ["--lib"]),
        "--", *cases, "--test-threads=1", required=cases,
    ))


def discovery():
    site = root / "site"
    rc_site.cli(
        bins,
        "quickstart",
        "rtsp://127.0.0.1:8554/live",
        "--root",
        site,
        "--site",
        "site:t17",
        "--no-model",
    )
    expected = {
        op["name"].replace(".", "_") for op in json.loads(registry)["operations"]
    }

    def session(inline):
        calls = [
            (
                "initialize",
                dict(
                    protocolVersion="2025-11-25",
                    capabilities={},
                    clientInfo=dict(name="test", version="1"),
                ),
            ),
            ("notifications/initialized", {}),
            ("tools/list", {}),
        ]
        if not inline:
            calls.extend(
                ("resources/read", dict(uri=f"fss://schemas/tools/{n}.json"))
                for n in sorted(expected)
            )
        frames = [
            dict(jsonrpc="2.0", method=m, params=p, **({} if i == 1 else {"id": i}))
            for i, (m, p) in enumerate(calls)
        ]
        out = subprocess.run(
            [
                "fss-mcp",
                "--root",
                site,
                "--principal",
                "principal:t17",
                *(["--inline-schemas"] if inline else []),
            ],
            env=rc_site.reader_env(bins),
            input="".join(json.dumps(f) + "\n" for f in frames),
            text=True,
            capture_output=True,
            check=True,
            timeout=60,
        )
        require(
            "FSS_SECRET_CANARY" not in out.stdout + out.stderr, "secret in MCP output"
        )
        lines = out.stdout.splitlines()
        replies = {json.loads(line)["id"]: line for line in lines}
        require(
            len(lines) == len(calls) - 1 == len(replies),
            "incomplete or duplicate reply",
        )
        require(
            "serverInfo" in json.loads(replies[0])["result"], "missing initialization"
        )
        tools = json.loads(replies[2])["result"]["tools"]
        require(
            len(tools) == len(expected) and {t["name"] for t in tools} == expected,
            "registry drift",
        )
        return replies

    compact, inline = session(False), session(True)
    require(len(compact[2].encode()) <= 12288, "compact catalog too large")
    for i, name in enumerate(sorted(expected), 3):
        (entry,) = json.loads(compact[i])["result"]["contents"]
        text = entry["text"]
        require(
            entry["uri"] == f"fss://schemas/tools/{name}.json"
            and json.loads(text)["name"] == name
            and "inputSchema" in json.loads(text)
            and text in inline[2],
            "schema mismatch",
        )
    return dict(
        tools=len(expected),
        compact_bytes=len(compact[2].encode()),
        inline_bytes=len(inline[2].encode()),
        hydrated=len(expected),
    )


with tempfile.TemporaryDirectory(prefix=f"fss-{suite}-") as tmp:
    root = pathlib.Path(tmp)
    # Commit archives keep their real commit time across extractions. Archiving
    # only the tree would touch every input on every warm Cargo invocation.
    subprocess.run(["git", "archive", "-o", root / "source.tar", source], check=True)
    src = root / "src"
    src.mkdir()
    subprocess.run(["tar", "-xf", root / "source.tar", "-C", src], check=True)
    os.chdir(src)
    # By default each run starts cold. Only private, caller-owned targets may be
    # supplied for iterative checks. Such runs are labeled and never count as cold.
    target = root / "target"
    if "FSS_RC_TARGET" in os.environ:
        # Never let a newer build hide changes in a replay of an older snapshot.
        parent = pathlib.Path(os.environ["FSS_RC_TARGET"])
        require(parent.is_absolute(), "FSS_RC_TARGET must be absolute")
        target = parent.resolve() / source
    os.environ["CARGO_TARGET_DIR"] = str(target)
    bins = target / "debug"
    registry = pathlib.Path("architecture/agent_operations.json").read_bytes()
    fixture = {
        "t17": "crates/fss-reference/tests/onvif_snapshot_contract.rs",
        "t20": "crates/fss-daemon/tests/live_coverage_topology_recovery.rs",
        "t22": "crates/fss-cli/src/quickstart_cmd.rs",
        "t23": "crates/fss-reference/src/alert_recovery_tests/backup_restore.rs",
        "t24": "crates/fss-cli/tests/mcp_14_ops_adversarial_e2e/fixtures.rs",
        "t25": "crates/fss-cli/tests/mcp_full_rehearsal_contract.rs",
        "t26": "crates/fss-cli/tests/mcp_14_ops_adversarial_e2e/scenario3_concurrency.rs",
        "t27": "tests/fixtures/media/jpeg/rgb_64x48_colorbars_420.jpg",
        "t28": "crates/fss-daemon/tests/real_camera_replay_and_soak_e2e.rs",
        "t30": "crates/fss-cli/tests/agent_effect_cli_contract.rs",
        "t29": "crates/fss-cli/src/site_probe/onvif_tests.rs",
        "t33": "crates/fss-model-ir/tests/fixtures/onnx/legacy_add_v1.hex",
        "t31": "crates/fss-cli/tests/status_real_root.rs",
        "t32": rc_site.AVC,
        "t37": "crates/fss-cli/tests/site_calibration_cli_contract.rs",
        "t38": "fixtures/site/manifest.v1.json",
        "t42": "fixtures/site/probes-avc-jpeg.v1.json",
    }[suite]
    basis = dict(
        source=source,
        cold="FSS_RC_TARGET" not in os.environ,
        host=platform.system() + "-" + platform.machine(),
        compiler=output("rustc", "-V"),
        lock_sha256=digest(pathlib.Path("Cargo.lock").read_bytes()),
        registry_sha256=digest(registry),
        fixture_sha256=digest(pathlib.Path(fixture).read_bytes()),
    )
    if suite == "t22":
        # The selected tree owns both lab peers, including when the invoking
        # checkout has moved on. Do not silently replay a different driver.
        require(digest(pathlib.Path(rc_site.__file__).read_bytes()) ==
                digest(pathlib.Path("scripts/e2e/rc_site.py").read_bytes()),
                "replay this source with its matching rc_site driver")
        basis.update(
            avc_fixture_sha256=digest(pathlib.Path(rc_site.AVC).read_bytes()),
            model_pin_sha256=digest(pathlib.Path("models/yolox-nano/yolox_nano.fmpk").read_bytes()),
            fixture_driver_sha256=digest(pathlib.Path("scripts/e2e/rc_site.py").read_bytes()),
            site_generation=1, sensor="sensor:fixed",
            receiver_sha256=digest(pathlib.Path("scripts/e2e/rc_standing.py").read_bytes()),
            receiver_contract_sha256=digest(pathlib.Path(
                "crates/fss-cli/tests/commissioning_alert_contract.rs").read_bytes()),
            silhouette_sha256=digest(pathlib.Path(
                "crates/fss-reference/tests/yolox_support/person.rs").read_bytes()),
            # Only the paired receiver arm proves an end-to-end alert.
            same_site_alert_chain=False,
        )
        names = ["fss", "fss-daemon", "fss-mcp"]
        if "FSS_RC_T121_CHROMIUM" in os.environ:
            basis["dashboard_inputs"] = dashboard_inputs()
        if "FSS_RC_T73_WIDTHS" in os.environ:
            require(os.environ["FSS_RC_T73_WIDTHS"] == "1", "invalid extended commissioning option")
            basis["pulse_width_inputs"] = {p: digest(pathlib.Path(p).read_bytes()) for p in (
                "scripts/e2e/rc_pulse_widths.py", "scripts/e2e/rc_pulse_report.py",
                "scripts/verify_agent_reply.py", "crates/fss-cli/tests/commissioning_alert_contract/widths.rs",
            )}
        stage("build", build)
        stage("relative-commissioning-root", lambda: rc_site.commissioned_directory(
            bins, root / "cwd",
        ))
        retained_contract("socket-boundary", "fss-cli", "quickstart_layout_tests", [
            "quickstart_keeps_one_absolute_destination_across_working_directories",
            "quickstart_admits_the_last_local_socket_byte_and_refuses_overflow_before_writes",
        ])
        stage("disconnected-then-streaming", lambda: rc_site.geometry(
            bins, root / "commission", "160x128", True, commission=True,
        ))
        cuts = [
            "commissioning_does_not_adopt_a_stranded_layout",
            "commissioning_refuses_concurrent_setup_and_staged_storage",
            "commissioning_restart_after_each_published_step",
            "quickstart_imports_0600_secret_files_into_vault_and_rejects_loose_perms",
            "rc16_quickstart_initializes_v2_layout_so_doctor_and_session_open_succeed_immediately",
            "quickstart_writes_unified_v2_manifest_valid_in_both_parsers_with_signed_single_cam_rule",
            "quickstart_refuses_inline_credentials_and_plaintext_webhook",
        ]
        stage("publication-cuts", lambda: cargo(
            "test", "-p", "fss-cli", "-p", "fss-daemon", "--lib", "--",
            "quickstart_cmd::tests", "--test-threads=1", required=cuts,
        ))
        retained_contract("readiness", "fss-daemon", "camera_readiness_contract", [
            "accepted_idle_session_is_not_covered_and_first_frame_watchdog_still_runs",
            "source_gap_includes_both_clock_envelopes_without_fabricating_arrival_time",
            "source_end_reconnect_requires_two_fresh_frames_and_preserves_the_coverage_gap",
            "an_idle_restarted_session_and_its_retry_never_advance_last_seen",
            "every_source_gap_in_a_burst_survives_recovery_and_canonical_rebuild",
            "readiness_requires_two_retained_samples_and_reconnect_proves_it_again",
        ])
        retained_contract("clock-and-loss", "fss-daemon", "sensor_health_contract", [
            "stalled_rtp_clock_with_changing_images_withdraws_coverage_and_keeps_recording",
            "same_poll_clear_screen_then_terminal_loss_cannot_emit_coverage_recovery",
        ])
        retained_contract("permit", "fss-daemon", None, [
            "coverage_identity_binds_the_complete_sensor_zone_pair_with_bounded_ids",
            "single_sensor_dispatch_requires_exact_privacy_receipt_and_current_generation",
            "retained_single_sensor_dispatch_keeps_explicit_policy_and_exact_witness_binding",
            "standing_dispatch_refuses_source_loss_corruption_deletion_and_changed_privacy",
        ])
        retained_contract("coverage-and-lost-ack", "fss-reference", None, [
            "native_coverage_binding_and_retraction_require_the_same_pair",
            "lost_ack_after_cold_preparation_survives_restart_and_cancellation",
            "published_wire_before_journal_observation_survives_restart_without_resend",
        ])
        stage("witness-to-receipt", lambda: cargo(
            "test", "-p", "fss-cli", "--test", "commissioning_alert_contract", "--",
            "--include-ignored", "--test-threads=1", "--show-output",
            required=[
                "receiver_refuses_missing_and_changed_inputs_and_only_reports_bounded_stages",
                "authenticated_one_camera_receipt_survives_restart_and_reconciles",
                "status_never_certifies_a_torn_or_replaced_standing_journal",
            ],
        ))
        sys.exit(0)
    if suite == "t20":
        retained_contract("topology-recovery", "fss-daemon", "live_coverage_topology_recovery", [
            "rc27_failed_candidate_never_publishes_or_becomes_a_false_noop",
            "rc27_recovery_to_committed_inputs_rebuilds_after_refusal",
            "rc27_declaration_only_changes_and_empty_publications_are_versioned",
            "rc27_uninitialized_empty_and_duplicate_observations_keep_explicit_state",
            "rc27_interrupted_trace_matches_clean_graph_rebuilds",
        ])
        retained_contract("topology-oracle", "fss-daemon", None, [
            "rc27_generation_exhaustion_withholds_topology_without_reusing_an_identity",
            "rc17_live_dbsp_200_step_randomized_trace_matches_batch_oracle_bit_for_bit",
        ])
        sys.exit(0)
    if suite == "t25":
        basis.update(
            views_sha256=digest(pathlib.Path("architecture/agent_views.json").read_bytes()),
            campaign_sha256=digest(pathlib.Path(
                "crates/fss-qual-sim/src/slo_agent_handoff_001.rs"
            ).read_bytes()),
            campaign_budget_seed=20261124213,
        )
        retained_contract("pulse-boundaries", "fss-reference", None, [
            "pulse_open_and_session_read_enforce_independent_token_ceilings",
            "spent_grant_survives_open_retry_handoff_and_cold_resume",
            "h0_h1_cold_reopen_charges_once_per_delivery_and_never_revives_consumed_cursor",
            "pulse_preserves_minority_world_and_refuses_unsummarizable_contradiction",
            "pulse_stays_within_300_token_cap_across_2_10_and_50_cameras_without_omitting_critical_items",
            "later_open_retries_retain_the_original_lease_workspace_mission_and_narrowed_grants",
            "relative_opening_retries_keep_deadlines_and_pulse_preserves_lapsed_claims",
            "quiet_runtime_session_expires_at_its_exact_boundary_and_cold_reopen_cannot_revive_it",
        ])
        retained_contract("obligations-and-resnapshot", "fss-reference", "deployment_mission_lifecycle_contract", [
            "uncertain_dispatched_effect_stays_reconciling_after_explicit_decision_deadline",
            "current_session_orientation_protects_stale_workspace_without_rebase_or_clock_write",
            "pinned_mission_follow_preserves_objective_and_replays_effect_progress_before_resnapshot",
        ])
        for run in (1, 2):
            stage(f"handoff-{run}", lambda: tests(
                "fss-qual-sim", ["--test", "slo_agent_handoff_001_qualification_contract"], [
                    "slo_agent_handoff_001_registry_provenance_matches_normative_files",
                    "slo_agent_handoff_001_reference_campaign_is_bit_identical_and_qualifies_gate_115",
                    "gate_115_handoff_rejects_all_22_prereq_drift_tamper_expiry_upgrade_and_overclaim_classes",
                    "slo_agent_handoff_001_never_drops_nominal_failures_from_denominator",
                ],
            ))
        stage("mcp-rehearsal", lambda: cargo(
            "test", "-p", "fss-cli", "--test", "mcp_full_rehearsal_contract",
            "--", "--test-threads=1", "--show-output",
            required=["full_14_operation_mcp_rehearsal_and_explain_parity"],
        ))
        sys.exit(0)
    if suite == "t26":
        basis.update(
            cap_bytes=4194304,
            storage_fixture_sha256=digest(pathlib.Path(
                "crates/fss-daemon/tests/storage_retention_restart_contract.rs"
            ).read_bytes()),
            alert_fixture_sha256=digest(pathlib.Path(
                "crates/fss-daemon/src/storage/notification_reconciliation/tests.rs"
            ).read_bytes()),
            camera_fixture_sha256=digest(pathlib.Path(fixture).with_name("fixtures.rs").read_bytes()),
            seed_generations=list(range(11, 91)), manifest_schema="fss.site_manifest.v1",
        )
        retained_contract("held-alert-restart", "fss-daemon", None, [
            "pressure_restart_preserves_held_alert_expired_lease_and_unresolved_delivery",
            "terminal_release_allows_retention_to_unblock_recording_capacity",
            "releasing_one_incident_preserves_other_incident_and_operator_holds",
            "unresolved_events_never_release_and_resolved_lineage_is_supported",
            "interrupted_after_publication_resumes_exact_record_after_reopen_and_later_head",
            "live_record_floor_pauses_only_fully_protected_storage_and_survives_reopen",
        ])
        stage("pinned-shutdown", lambda: tests("fss-daemon", ["--test", "daemon_supervisor_contract"], [
            "disk_critical_pinned_quota_pauses_ingest_without_evicting_holds",
            "full_camera_quota_pauses_only_its_recording_and_perception",
        ]))
        stage("paired-drain", lambda: cargo(
            "test", "-p", "fss-daemon", "--test", "storage_retention_restart_contract",
            "--", "--test-threads=1", "--show-output", required=[
                "pinned_camera_refuses_only_its_own_frames_at_exact_cap_across_restart",
                "four_mib_stress_refuses_new_frames_without_losing_either_held_source",
                "cancelled_writer_drains_or_refuses_at_the_held_record_floor",
                "cancelled_gop_flush_keeps_source_frames_for_an_authorized_retry",
                "restart_completes_missing_gop_catalog_root_without_another_canonical_commit",
            ],
        ))
        cases = [
            "four_readers_observe_eight_cameras_across_held_capacity_boundary",
            "denied_reader_does_not_strand_other_clients_or_daemon",
            "scenario_3_concurrent_4_agents_vs_live_8_camera_daemon_stress",
        ]
        stage("live-readers", lambda: cargo(
            "test", "--release", "-p", "fss-cli", "--test", "mcp_14_ops_adversarial_e2e",
            "--", *cases, "--test-threads=1", "--show-output", required=cases,
        ))
        sys.exit(0)
    if suite == "t28":
        import rc_soak

        retained_contract("matched-pairs", "fss-reference", "live_corroborate_contract", [
            "matched_pair_requires_current_independent_support",
            "replayed_source_across_independent_camera_ids_is_held",
            "invalidated_camera_tracks_and_clock_cannot_match_later_observations",
            "scenario_a_wyze_and_unifi_independent_clusters_corroborate_under_10ms",
            "scenario_b_shared_wifi_failure_domain_withholds_corroboration",
            "scenario_c_ten_second_clock_skew_abstains",
        ])
        retained_contract("certificate-expiry", "fss-reference", "calibration_invalidators_rollback_contract", [
            "invalidators_firmware_device_resolution_crop_expiry_reprojection_and_extrinsics_cascade",
        ])
        retained_contract("protected-record-floor", "fss-daemon", None, [
            "live_record_floor_pauses_only_fully_protected_storage_and_survives_reopen",
        ])
        retained_contract("custody", "fss-daemon", "daemon_supervisor_contract", [
            "disk_critical_pinned_quota_pauses_ingest_without_evicting_holds",
            "full_camera_quota_pauses_only_its_recording_and_perception",
        ])
        retained_contract("restart", "fss-daemon", "storage_retention_restart_contract", [
            "durable_hold_blocks_restart_ingest_until_release_and_retirement_rebuilds",
        ])
        basis.update(source_generations=[1, 2], activity_generation="model:fss-activity:v1",
                     calibration="cal:soak-person:v1", lab="synthetic hints, common simulation clock")
        rc_soak.run(root, stage, tests, basis)
        sys.exit(0)
    if suite == "t42":
        basis["receipt_schema_sha256"] = digest(pathlib.Path("schemas/site_probe_receipt.v1.json").read_bytes())
        basis["source_generations"] = [item["source_generation"] for item in json.loads(pathlib.Path(fixture).read_bytes())]
        retained_contract("receipts", "fss-reference", None, [
            "jpeg_sender_diagnostics_preserve_receipt_identity_and_original_errors",
            "probe_cadence_wrap_and_selected_media_are_exact",
            "zero_ssrc_is_an_exact_observation_not_an_automatic_selection_sentinel",
        ])
        retained_contract("mixed-site", "fss-cli", "site_cli_contract", [
            "jpeg_native_limits_refuse_the_complete_site_without_substituting_probe_observations",
            "mixed_jpeg_zero_pin_survives_timestamp_wrap_and_changes_both_approvals",
            "mixed_avc_jpeg_fixture_matches_native_capture_with_and_without_unread_credentials",
            "all_jpeg_site_binds_reserved_pin_parent_and_exact_retention_receipts",
        ])
        retained_contract("native", "fss-cli", "fss-capture-rtsp", [
            "pinned_zero_and_one_reject_substitution_and_reopen_exact_originals",
            "auto_sender_from_setup_or_first_rtp_including_zero_reopens_exact_originals",
            "automatic_selection_cannot_reuse_a_pinned_sender_approval_including_zero",
            "source_resolution_cannot_change_epoch_or_a_pinned_sender",
            "cold_replay_requires_the_observed_numeric_sender_and_accepts_zero",
            "prelude_flush_authority_failure_keeps_acknowledged_prefix_and_blocks_media",
        ], binary=True)
        retained_contract("custody", "fss-cli", "rtsp_jpeg_import_cli", [
            "missing_store_wrong_pin_and_nested_alias_never_become_a_successful_import",
            "intact_reconstructed_jpeg_cannot_replace_lost_retained_original_packets",
            "complete_original_prefix_imports_retries_and_decodes_after_the_source_archive_is_offline",
        ])
        sys.exit(0)
    if suite == "t37":
        basis.update(
            views_sha256=digest(pathlib.Path("architecture/agent_views.json").read_bytes()),
            subscription_sha256=digest(pathlib.Path(
                "crates/fss-cli/tests/follow_subscription_cli_contract.rs"
            ).read_bytes()),
            replay_sha256=digest(pathlib.Path(
                "crates/fss-reference/tests/follow_session_delivery_contract.rs"
            ).read_bytes()),
            camera_handles=[21, 22], initial_intrinsics=1, initial_extrinsics=1,
        )
        packages = ["-p", "fss-cli", "-p", "fss-reference"]
        calibration = [
            "calibrated_coverage_retains_the_calibration_digest_and_generations_and_reopens_cold",
            "an_adopted_calibration_is_recorded_adopted_current_and_reopens_cold",
            "owner_invalidation_withdraws_retained_coverage_and_requires_fresh_newer_recovery",
            "a_stale_camera_generation_is_refused_before_anything_is_appended",
            "orientation_reads_event_metadata_without_requiring_the_original_recording",
            "every_orientation_view_binds_its_registered_view_and_budget",
        ]
        stage("cold-calibration", lambda: cargo(
            "test", *packages, "--test", "site_calibration_cli_contract",
            "--test", "orient_cli_contract", "--", *calibration, "--test-threads=1",
            "--show-output", required=calibration,
        ))
        delivery = [
            "current_doctor_drift_requires_resnapshot_without_consuming_a_populated_pending_page",
            "missing_publication_child_blocks_ack_until_exact_custody_is_restored",
            "revoked_ack_authority_leaves_the_original_page_available_once_reauthorized",
            "wrong_ack_scope_and_principal_cannot_consume_an_existing_pending_page",
            "pending_delivery_survives_cli_restart_and_mcp_resume_with_exact_ack_identity",
            "populated_case_mutation_requires_resnapshot_without_consuming_pending_ack",
            "current_history_change_during_ack_reconstruction_does_not_consume_pending",
            "effect_uncertainty_survives_disconnect_until_a_separately_delivered_verification",
            "cancelled_release_retains_delivery_and_failed_successor_reports_committed_ack",
        ]
        stage("pending-delivery", lambda: cargo(
            "test", *packages, "--test", "follow_subscription_cli_contract",
            "--test", "follow_session_delivery_contract", "--", *delivery,
            "--test-threads=1", required=delivery,
        ))
        sys.exit(0)
    if suite == "t38":
        basis["projection_sha256"] = digest(pathlib.Path("schemas/site_probe_preview.v1.json").read_bytes())
        retained_contract("private-review", "fss-cli", None, [
            "private_review_requires_the_exact_manifest_and_never_changes_public_approval",
            "approval_binds_every_selection_and_the_complete_manifest",
            "pure_preview_keeps_exact_approval_and_redacts_the_unread_realm",
            "preview_redacts_capabilities_and_never_claims_historical_http_authentication",
        ])
        retained_contract("command", "fss-cli", "vit_003_site_probe_e2e_contract", [
            "vit003_preview_and_mismatched_approval_never_contact_camera_or_read_credentials",
            "vit003_approved_rtsp_probe_avc_hevc_jpeg_and_digest_auth_to_plan",
            "vit003_fault_matrix_teardown_loss_sender_switch_cadence_and_bad_sdp",
            "vit003_session_output_and_missing_credential_refusal",
        ])
        # Use an access-time-capable filesystem. An approved probe must prove
        # that a read actually changes the witness before it can support a negative.
        with tempfile.TemporaryDirectory(prefix="fss-t38-io-", dir="/tmp") as site:
            stage("io-witnesses", lambda: rc_site.probe_disclosure(bins, pathlib.Path(site)))
        retained_contract("protected-routes", "fss-cli", "site_probe_cli_contract", [
            "preview_and_mismatched_approval_do_not_connect_or_resolve_credentials",
            "approved_missing_credentials_fail_before_connect_without_disclosing_the_path",
            "private_digest_credentials_sign_exact_requests_without_entering_the_receipt",
            "credential_revocation_after_play_closes_locally_and_preserves_remote_uncertainty",
            "onvif_digest_probe_uses_existing_private_credentials_and_leaves_http_untouched",
            "avc_and_hevc_private_receipts_feed_the_same_bound_site_plan",
        ])
        retained_contract("mcp", "fss-cli", "fss_177_180_mcp_control_plane_conformance", [
            "fss_179_protocol_taint_secret_canary_and_redaction_conformance",
        ])
        sys.exit(0)
    if suite == "t24":
        retained_contract("descriptor", "fss-reference", "agent_event_hydration_contract", [
            "native_revision_requires_the_event_ledger_prefix_as_independent_provenance",
            "exact_two_hop_incidence_neighborhood_excludes_other_components_and_third_hop",
            "inconsistent_contributing_revision_refuses_without_a_partial_artifact",
            "descriptor_binds_privacy_epoch_and_never_supplies_missing_grants",
            "stale_revision_effect_prefix_and_session_lifetime_refuse_whole_catalog",
        ])
        retained_contract("native-reads", "fss-cli", None, [
            "native_h2_refuses_translation_without_machine_output_mode",
            "runtime_only_session_is_explicitly_refused_without_writing_a_watermark",
            "native_expiry_tombstone_cannot_be_resurrected_by_read_only_hydration",
            "revoked_native_read_grant_is_not_rescued_by_explicit_hydration_capability",
            "wrong_pin_refuses_h2_and_h3_before_missing_selected_provenance",
            "actual_h0_descriptor_admits_h2_without_mutating_its_session",
            "native_h2_refuses_deleted_frame_identity_and_new_privacy_policy",
            "native_h2_exact_anchor_and_native_only_preconditions_cannot_be_omitted",
            "native_h2_preserves_shared_domain_and_uncalibrated_holds",
            "native_h2_transport_preserves_budget_and_launcher_grant_boundaries",
            "legacy_session_and_descriptor_path_never_fabricates_native_session_authority",
            "native_h2_reopens_full_calibrated_explanation_without_writes",
            "native_h2_current_successor_preserves_exact_original_producer",
            "mixed_deletion_history_preserves_unrelated_native_h2_and_h3",
            "native_h2_mcp_cli_and_library_return_identical_complete_envelopes",
            "prediction_dependencies_do_not_corroborate_one_domain",
            "native_h3_cross_chunk_refuses_deleted_retired_or_corrupt_predecessors",
            "native_event_h3_cross_chunk_requires_every_active_dependency_hold",
            "native_event_h3_cross_chunk_uses_held_predecessors_without_disclosing_extra_frames",
            "native_h3_cross_chunk_transport_preserves_launcher_capability_and_budget_refusals",
            "native_h3_cross_chunk_mcp_translation_cli_and_library_return_identical_envelopes",
        ])
        retained_contract("cold-transport", "fss-cli", "hydration_h2_h3_contract", [
            "runtime_cli_session_refuses_readonly_h2_h3_without_media_or_writes",
            "h2_and_h3_end_to_end_cli_mcp_and_adversarial_privacy_audit",
        ])
        # Keep the original warm p99 assertion on the optimized MCP executable.
        retained_contract("lifecycle", "fss-cli", "mcp_14_ops_adversarial_e2e", [
            "scenario_1_full_14_tool_lifecycle_against_live_daemon",
        ], release=True)
        sys.exit(0)
    if suite == "t27":
        retained_contract("codec", "fss-codec-mjpeg", "jpeg_contract", [
            "unsupported_coding_and_component_contracts_are_explicit",
            "every_truncated_prefix_and_trailing_suffix_fails",
        ])
        retained_contract("container", "fss-container", "avi_mjpeg_contract", [
            "every_incomplete_file_refuses_without_returning_a_partial_index",
            "every_parser_checkpoint_can_cancel_the_whole_selection",
        ])
        retained_contract("optical", "fss-reference", None, [
            "optical_work_allowance_never_resets_at_a_gap_and_cancellation_has_no_partial_receipt",
            "optical_cancellation_after_a_gap_or_without_interior_never_seals_a_prefix",
            "cancelled_decode_empty_poll_and_final_release_never_return_watch_evidence",
            "optical_watch_policy_withholds_candidates_and_negative_coverage_before_publication",
            "optical_watch_clear_frames_retain_exact_policy_and_measurements_with_candidate",
        ])
        retained_contract("dwell", "fss-reference", "recorded_dwell_health_contract", [
            "optical_cancellation_returns_no_report_and_publication_resumes_only_exact_approval",
        ])
        retained_contract("retained-avi", "fss-reference", "avi_file_ingest_contract", [
            "avi_samples_with_unsupported_component_ids_or_truncation_cannot_decode",
            "cold_avi_watch_replays_pixels_and_cancelled_screening_commits_nothing",
            "auto_and_explicit_import_cold_reopen_and_decode_preserve_original_frames",
        ])
        retained_contract("cold-cli", "fss-cli", "file_cli_contract", [
            "avi_import_cold_verify_extract_and_native_decode_use_the_ordinary_entry_point",
        ])
        sys.exit(0)
    if suite == "t30":
        retained_contract("projection", "fss-reference", None, [
            "projection_refuses_missing_witnesses_and_changed_protected_worlds",
            "canonical_projection_collapses_parallel_condition_edges_but_binds_full_plan",
            "dominators_identify_steps_on_every_path_from_declared_entry",
            "internal_node_cannot_be_selected_as_a_fake_entry",
            "self_loop_refuses_under_registered_simple_graph_policy",
            "scc_reports_control_cycles_without_treating_them_as_execution_authority",
            "post_build_plan_mutation_cannot_reuse_the_projection_witness",
        ])
        retained_contract("preview", "fss-cli", "agent_effect_cli_contract", [
            "preview_recomputes_obligation_graph_without_preparing_an_effect",
            "a_plan_withdrawn_before_preparation_closes_and_can_never_be_prepared",
            "plan_prepare_commit_sends_exactly_once_and_shares_the_alert_identity",
        ])
        sys.exit(0)
    if suite == "t33":
        stage(
            "model-ir",
            lambda: cargo(
                "test",
                "--no-fail-fast",
                "-p",
                "fss-model-ir",
                "--test",
                "model_ir_contract",
                "--test",
                "model_ir_v2_contract",
                "--test",
                "memory_plan_contract",
                required=[
                    "frozen_digest_vectors_survive_repeated_replay",
                    "scratch_arena_binds_offsets_without_changing_input_identities",
                    "scratch_domain_removal_duplicate_and_foreign_alias_are_detected",
                    "test_owned_digest_domains_match_frozen_identities",
                    "historical_v1_graph_fixture_keeps_its_exact_bytes_and_digest",
                    "both_operator_tables_are_frozen_and_v1_apis_stay_v1",
                ],
            ),
        )
        stage(
            "registry",
            lambda: dict(
                result=output("python3", "scripts/check-policy.py", "--skip-manifest")
            ),
        )
        sys.exit(0)
    if suite == "t23":
        stage(
            "journal",
            lambda: tests(
                "fss-ledger",
                ["--test", "existing_journal_contract"],
                [
                    "authority_recovery_never_recreates_repairs_or_follows_a_replaced_journal",
                    "existing_bounded_owner_refuses_symlinks_and_preserves_incomplete_history",
                ],
            ),
        )
        stage(
            "recovery",
            lambda: tests(
                "fss-reference",
                ["--lib"],
                [
                    "eligibility_requires_the_typed_refusal_even_with_identical_detail",
                    "cancellation_cannot_claim_that_a_restored_preparation_was_never_sent",
                    "generic_authority_append_cannot_shadow_or_remove_the_restore_fence",
                    "inert_bundle_refuses_open_and_repair_without_journal_changes",
                    "restored_deployment_refuses_new_preparation_without_changing_pending_work",
                    "restored_prepared_alert_and_rehydrated_plan_refuse_all_dispatch_owners",
                    "restored_webhook_refuses_before_commit_connection_or_false_cancellation",
                    "lost_ack_after_cold_preparation_survives_restart_and_cancellation",
                    "published_wire_before_journal_observation_survives_restart_without_resend",
                    "restart_reclassifies_a_committed_operation_without_provider_record_as_indeterminate",
                    "terminal_operator_reconciliation_preserves_separate_actual_wire_custody",
                ],
            ),
        )
        stage(
            "notification",
            lambda: tests(
                "fss-daemon",
                ["--lib"],
                [
                    "standing_fixture_requires_a_scoped_secret_handle",
                    "single_sensor_dispatch_requires_exact_privacy_receipt_and_current_generation",
                    "single_sensor_restore_fence_refuses_queued_and_new_witnesses",
                    "retained_single_sensor_dispatch_keeps_explicit_policy_and_exact_witness_binding",
                    "retained_single_sensor_dispatch_refuses_custody_and_privacy_invalidation",
                    "single_sensor_preparation_publishes_buffered_source_and_rejects_generation_aliases",
                    "standing_dispatch_allows_unrelated_head_but_refuses_event_successor",
                    "standing_dispatch_refuses_source_loss_corruption_deletion_and_changed_privacy",
                    "standing_dispatch_requires_the_current_canonical_projection",
                ],
            ),
        )
        stage(
            "backup",
            lambda: tests(
                "fss-reference",
                ["--test", "deployment_backup_contract"],
                [
                    "held_writer_incomplete_deletion_and_dirty_staging_are_never_repaired_by_backup",
                    "exact_roundtrip_keeps_originals_holds_deletion_and_fresh_store_identity",
                    "cancellation_at_every_restore_boundary_keeps_the_destination_inactive",
                    "unsafe_or_foreign_snapshot_state_refuses_without_destination_or_repair",
                ],
            ),
        )
        stage(
            "campaign",
            lambda: tests(
                "fss-qual-sim",
                ["--test", "slo_alert_001_qualification_contract"],
                [
                    "slo_alert_001_registry_provenance_matches_normative_files",
                    "slo_alert_001_reference_campaign_is_bit_identical_and_passes_gate_060",
                    "gate_060_rejects_all_15_breach_tamper_expiry_drift_conflation_and_overclaim_classes",
                    "slo_alert_001_never_drops_nominal_failures_and_reports_delivery_separately",
                ],
            ),
        )
        refusal = "a_single_sensor_watch_event_is_not_alert_eligible"
        stage(
            "eligibility-cli",
            lambda: cargo(
                "test", "-p", "fss-cli", "--test", "corroborate_cli_contract",
                "--", refusal, "--test-threads=1", required=[refusal],
            ),
        )
        sys.exit(0)
    if suite == "t29":
        cases = [
            "replacing_receipt_parent_keeps_output_path_but_invalidates_approval",
            "unsafe_receipt_paths_are_refused_before_approval_and_never_written",
            "protected_owner_refuses_public_files_symlinks_hardlinks_and_existing_receipt",
        ]
        integration = [
            "replacing_private_parent_after_preview_refuses_before_connect",
            "unsafe_handoff_permissions_and_existing_receipt_refuse_before_connect",
        ]
        # Changing the parent's umask could expose a concurrently created file.
        # Each new child runs the same three contracts in its own process.
        for mask in (0o002, 0o022, 0o077):
            stage(
                f"umask-{mask:03o}",
                lambda: cargo(
                    "test",
                    "-p",
                    "fss-cli",
                    "--lib",
                    "--",
                    *cases,
                    "--test-threads=1",
                    required=cases,
                    child_umask=mask,
                ),
            )
            stage(
                f"cli-umask-{mask:03o}",
                lambda: cargo(
                    "test",
                    "-p",
                    "fss-cli",
                    "--test",
                    "site_probe_cli_contract",
                    "--",
                    *integration,
                    "--test-threads=1",
                    required=integration,
                    child_umask=mask,
                ),
            )
        sys.exit(0)
    if suite == "t31":
        names = ["fss", "fss-daemon"]
        stage("build", build)
        stage(
            "identity",
            lambda: tests(
                "fss-daemon",
                ["--lib"],
                ["stale_descriptor_cannot_label_live_status_or_target_a_restarted_daemon"],
            ),
        )
        stage(
            "status",
            lambda: tests(
                "fss-cli",
                ["--test", "status_real_root"],
                [
                    "commissioned_v2_status_tracks_the_same_root_across_restart",
                    "v2_status_refuses_incomplete_and_corrupt_roots",
                    "file_import_roots_report_a_file_source_without_live_continuity",
                ],
            ),
        )
        stage("lifecycle", lambda: rc_site.lifecycle(bins, root))
        sys.exit(0)
    if suite == "t32":
        for key, path, selected in (
            ("runner_sha256", __file__, "scripts/e2e/rc_contract.py"),
            ("fixture_driver_sha256", rc_site.__file__, "scripts/e2e/rc_site.py"),
        ):
            recorded = digest(pathlib.Path(selected).read_bytes())
            require(recorded == digest(pathlib.Path(path).read_bytes()),
                    "replay T32 with the runner and camera peer from the selected tree")
            basis[key] = recorded
        names = ["fss", "fss-daemon"]
        stage("build", build)

        def invalid_dimensions():
            for value in ("0x32", "32x0", "4097x128", "160x4097"):
                site = root / value
                cmd = [
                    "fss",
                    "quickstart",
                    "rtsp://127.0.0.1:8554/live",
                    "--root",
                    site,
                    "--dimensions",
                    value,
                    "--no-model",
                    "--json",
                ]
                result = subprocess.run(cmd, env=rc_site.reader_env(bins), capture_output=True, timeout=10)
                require(
                    result.returncode == 2
                    and not site.exists()
                    and b"ERR-CLI-MALFORMED-VALUE-001" in result.stdout + result.stderr,
                    "out-of-bounds size admitted or wrong diagnostic",
                )
            return dict(refused=4, error_id="ERR-CLI-MALFORMED-VALUE-001")

        stage("invalid-sizes", invalid_dimensions)
        stage(
            "geometry",
            lambda: tests(
                "fss-daemon",
                ["--lib"],
                [
                    "geometry_mismatch_is_a_local_gap_before_ring_and_inference",
                    "video_only_reconnect_rechecks_sdp_before_setup_and_recovers",
                    "video_only_inband_rechecks_geometry_before_decode_and_recovers",
                    "daemon_drains_delayed_eof_frames_and_disconnects_on_incomplete_native_picture",
                ],
            ),
        )
        stage(
            "binding",
            lambda: tests(
                "fss-cli",
                ["--lib"],
                [
                    "quickstart_pass3_model_autodetect_systemd_escaping_json_flag_and_manifest_digest"
                ],
            ),
        )
        for model in (False, True):
            for size in ("192x128", None, "160x128"):
                label = f"{size or 'omitted'}-model-{int(model)}"
                stage(label, lambda: rc_site.geometry(bins, root / label, size, model))
        stage(
            "changed-id",
            lambda: rc_site.geometry(
                bins, root / "alt", "160x128", False, "sensor:other"
            ),
        )
        stage(
            "square",
            lambda: rc_site.geometry(bins, root / "square", None, False, square=True),
        )
        sys.exit(0)
    require(suite == "t17", "unknown suite")
    names = [
        "fss",
        "fss-mcp",
        "fss-file",
        "fss-event",
        "fss-infer",
        "fss-evaluate",
        "fss-daemon",
    ]
    stage("build", build)
    stage("libraries", libraries)
    stage(
        "transport",
        lambda: tests(
            "fss-reference",
            ["--lib"],
            ["transport_dispatch_checks_route_and_trust_before_connect"],
        ),
    )
    stage(
        "capture",
        lambda: tests(
            "fss-reference",
            ["--test", "onvif_snapshot_contract"],
            [
                "native_content_length_and_chunked_snapshots_preserve_exact_source",
                "returned_uri_cannot_broaden_approved_peer_or_origin",
            ],
        ),
    )
    stage(
        "observer",
        lambda: tests(
            "fss-daemon",
            ["--lib"],
            [
                "rc14_live_factory_honestly_refuses_span03_unknown_driver_and_unloaded_fmpk",
                "rc14_live_anthropic_and_gemini_loopback_http_plus_gemini_query_key_refusal",
            ],
        ),
    )
    stage(
        "protected",
        lambda: tests(
            "fss-cli",
            ["--lib"],
            [
                "rc13_world_envelope_computes_real_collapse_discriminators_and_dominated_count"
            ],
        ),
    )
    stage(
        "malformed",
        lambda: tests(
            "fss-cli",
            ["--bin", "fss-mcp"],
            [
                "extract_full_tool_schema_ignores_nested_description_lookalikes_and_unknown_uri_returns_code",
                "rc13_compact_tools_list_under_12kb_and_static_schema_resources_match_full_catalog",
            ],
        ),
    )
    stage("discovery", discovery)
