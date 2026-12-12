"""Bounded local regression runs on a git archive. Test programs only, no external endpoints."""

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


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


suite = sys.argv.pop(1)
script = f"scripts/e2e/rc_{suite}_contract.sh"
tree = output(
    "git",
    "rev-parse",
    "--verify",
    "--end-of-options",
    (sys.argv[1] if len(sys.argv) > 1 else "HEAD") + "^{tree}",
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def stage(name, run):
    started = time.monotonic_ns()
    record = dict(
        case=name,
        tree=tree,
        seed=0,
        expected="pass",
        observed="fail",
        exit=1,
        replay=script + " " + tree,
        **basis,
    )
    try:
        record.update(run())
        record.update(observed="pass", exit=0)
    except subprocess.CalledProcessError as exc:
        record["exit"] = exc.returncode
        log = exc.stdout if isinstance(exc.stdout, bytes) else b""
        record["failure"] = (
            "offline_dependency"
            if b"no matching package named" in log or b"failed to download" in log
            else "command_failed"
        )
        raise
    finally:
        record["elapsed_ms"] = (time.monotonic_ns() - started) // 1000000
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        record["peak_child_bytes_so_far"] = usage.ru_maxrss * (
            1 if sys.platform == "darwin" else 1024
        )
        print(json.dumps(record, sort_keys=True), flush=True)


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
        and "FSS_SECRET_CANARY" not in transcript,
        "secret in cargo output",
    )
    if proc.returncode:
        # Cargo output can include test inputs. Report locations and identities only.
        for line in transcript.splitlines():
            if re.match(
                r"^(error\[E\d+\]| +--> crates/|test [\w:]+ \.\.\. FAILED)", line
            ):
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
    return dict(
        command=" ".join(cmd),
        required=required,
        transcript_sha256=digest(proc.stdout),
        tests_passed=sum(
            int(n) for n in re.findall(r"test result: ok[.] (\d+) passed", transcript)
        ),
    )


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
                bins / "fss-mcp",
                "--root",
                site,
                "--principal",
                "principal:t17",
                *(["--inline-schemas"] if inline else []),
            ],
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
    subprocess.run(["git", "archive", "-o", root / "source.tar", tree], check=True)
    src = root / "src"
    src.mkdir()
    subprocess.run(["tar", "-xf", root / "source.tar", "-C", src], check=True)
    os.chdir(src)
    # By default each run starts cold. Only private, caller-owned targets may be
    # supplied for iterative checks. Such runs are labeled and never count as cold.
    target = pathlib.Path(os.environ.get("FSS_RC_TARGET", root / "target"))
    require(target.is_absolute(), "FSS_RC_TARGET must be absolute")
    os.environ["CARGO_TARGET_DIR"] = str(target)
    bins = target / "debug"
    registry = pathlib.Path("architecture/agent_operations.json").read_bytes()
    fixture = {
        "t17": "crates/fss-reference/tests/onvif_snapshot_contract.rs",
        "t23": "crates/fss-reference/src/alert_recovery_tests/backup_restore.rs",
        "t29": "crates/fss-cli/src/site_probe/onvif_tests.rs",
        "t33": "crates/fss-model-ir/tests/fixtures/onnx/legacy_add_v1.hex",
        "t31": "crates/fss-cli/tests/status_real_root.rs",
        "t32": rc_site.AVC,
    }[suite]
    basis = dict(
        cold="FSS_RC_TARGET" not in os.environ,
        host=platform.system() + "-" + platform.machine(),
        compiler=output("rustc", "-V"),
        lock_sha256=digest(pathlib.Path("Cargo.lock").read_bytes()),
        registry_sha256=digest(registry),
        fixture_sha256=digest(pathlib.Path(fixture).read_bytes()),
    )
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
                "fss-reference",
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
        names = ["fss", "fss-daemon"]
        stage("build", build)

        def invalid_dimensions():
            for value in ("0x32", "32x0", "4097x128", "160x4097"):
                site = root / value
                cmd = [
                    bins / "fss",
                    "quickstart",
                    "rtsp://127.0.0.1:8554/live",
                    "--root",
                    site,
                    "--dimensions",
                    value,
                    "--no-model",
                    "--json",
                ]
                result = subprocess.run(cmd, capture_output=True, timeout=10)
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
