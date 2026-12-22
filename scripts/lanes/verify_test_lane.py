"""Evidence checks shared by the agent and threat lanes. Never execute receipt argv."""
from collections import Counter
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
STATIC = {
    "scripts/schema_validate.py": "status=passed",
    "scripts/semantic_plane_checker.py": "[PASS] Three semantic planes audit passed",
    "scripts/architecture_registry_consistency.py": "[PASS] Architecture/registry consistency audit passed",
}
PILLARS = {
    "agent": {"cognitive_facet_and_schemas", "epistemic_and_world_envelope",
              "orientation_and_context", "contingent_planning_and_effects",
              "handoff_and_accretion"},
    "threat": {"calibration_and_alert_budget", "independence_and_failure_domains",
               "hard_negative_and_miss_ledger", "sensor_health_and_tamper",
               "multi_source_corroboration"},
    "privacy": {"mask_before_egress", "retention_and_data_classes",
                "export_and_consent", "deletion_closure_and_slo",
                "capability_noninterference"},
    "media": {"probe_and_cli", "codec_decode_and_encode",
              "container_and_malformed_gauntlet", "packet_framing_and_time",
              "tensor_lineage_and_decode_custody"},
    "model": {"artifact_identity_and_schema", "operator_coverage_and_differential",
              "deterministic_receipt_and_cli", "oom_cancel_and_resource_envelopes",
              "quality_perception_and_shadow_gates"},
    "geometry": {"reprojection_and_bundle", "twin_localization_and_drift",
                 "association_and_tracking", "coverage_and_graph_continuity",
                 "shuttle_mask_and_cli_e2e"},
    "archive": {"multipart_and_atp_custody", "restore_retrievability_and_deletion",
                "durable_ledger_and_slo", "root_last_publication_and_crash",
                "backup_s3_and_cli_processes"},
}
MEDIA_PROBE_MARKERS = (
    "probe matroska: exit 0",
    "probe isobmff-brand: exit 0",
    "probe jpeg: exit 0",
    "probe short-head: exit 10",
    "probe unknown: exit 11",
    "probe contradictory-head: exit 12",
    "parameters parameters-short: exit 10",
    "probe mpeg-ts-family: exit 0",
    "probe mpeg-ts-short-budget: exit 10",
    "probe annex-b-avc-params: exit 0",
    "probe mp4-avc-params: exit 0",
    "probe mp4-hevc-params: exit 0",
    "probe mkv-avc-params: exit 0",
    "probe mkv-live-params: exit 0",
    "probe mkv-hevc-params: exit 0",
    "probe mp4-byte-limit: exit 14",
    "probe mp4-unit-limit: exit 14",
    "probe annex-b-unit-limit: exit 14",
    "probe bad-bytes-zero: exit 2",
    "probe bad-units-no-params: exit 2",
)
SECRET_MARKERS = ("BEGIN PRIVATE KEY", "AKIA", "rtsp-pass-gen1", "password=", "Authorization: Bearer ")

# TEST-AGENT-CASE-001 is one proof across four harnesses. A positive test
# count alone cannot show that the named boundaries were exercised.
CASE_STEP = "agt-05b-test-agent-case-001"
CASE_PREFIX = "TEST-AGENT-CASE-001 "
SCHEDULER = "fss_216_voi_scheduler_contract"
# Golden roots of the fixed driveway fixture. Recheck the risk calculation and
# the fixture inputs before updating these on a contract or encoding change.
CASE_BASIS = "sha256:0b7348151f7ce4ba48a08df561920f090060978d2fba00a9e41c23afc872dd5b"
CASE_ANCHOR = "sha256:41997b63371af31b3cff18dd34ba40c7f0e47c191b2f3e9f9411b13cfb17a188"
CASE_DECISIONS = {
    "independent": "sha256:c64e98048b07eb803a3fa5d30847cbbe2ad6a3cdcff3da8e6e535ae178e572d9",
    "shared": "sha256:02d763e0c6b90b10a1009d4f72670f8726ad0446ce91d2b94ba7c8d85b29f3fd",
    "compromised": "sha256:dc91491dc75b4c7d026da12a23b4630ffa26de71b13374f0583f2bbef40017be",
    "over_budget": "sha256:2d02b022115e609bdd147db5ba8f4cb631bca110099b84f43b5a62325467edd8",
    "wait": "sha256:f312c3ccdca811fff9267091923847c6aaaa9a362e74eed77bb1bcd4d3c3eb60",
    "escalate": "sha256:28a41984da19792f912f2aa61ac1eab4e026bb7ab2f77b23adc5fc82946cd8d6",
    "stale": "sha256:2c824665bb070781b7f0631b93819f5875241cf6dd3e0b738e9346b8de1b7365",
}
CASE_ASSERTIONS = {
    "agent_investigation_contract": {
        "test_investigation_requires_competition_and_carries_epistemics",
        "test_investigation_discriminators_must_separate_existing_hypotheses",
        "case_discriminator_requires_distinct_competitors_and_paired_outcomes",
        "case_rejects_out_of_bounds_predictions_evidence_and_deadlines",
        "case_falsifying_observation_preserves_the_alternative_and_residual_gap",
    },
    SCHEDULER: {
        "protected_world_clamp_filters_before_optimization_and_selects_high_evoi_probe",
        "exhaustive_seeded_differential_oracle_proves_exact_bayes_risk_and_nonnegative_evoi",
        "permutation_invariance_shared_domain_discount_and_compromised_domain_refusal",
        "budget_exhaustion_stop_rules_stale_anchor_and_malformed_fault_matrix",
    },
    "investigate_cli_contract": {
        "a_case_lives_through_its_lifecycle_durably_typed_and_agent_plane_only",
        "refusals_are_typed_and_parse_errors_never_reach_the_store",
        "a_case_carried_across_a_resume_is_rebased_and_its_citations_readmitted",
        "feedback_is_grounded_evidence_linked_advisory_and_exactly_retried",
    },
    "mcp_investigation_contract": {
        "mcp_case_lifecycle_survives_restarts_and_preserves_native_revisions",
        "mcp_case_drift_requires_rebase_then_exact_citation_readmission",
        "mcp_inline_expansion_is_durable_and_notifications_cannot_write_cases",
        "wire::tests::chunk_boundaries_preserve_unicode_surrogates_and_literal_escapes",
        "wire::tests::large_outer_text_retains_the_full_native_document_and_exact_id",
        "wire::tests::malformed_strings_and_ambiguous_wrappers_are_never_masked",
        "wire::tests::semantic_and_non_content_string_limits_remain_enforced",
    },
}


def require(condition, reason, code=2):
    if not condition:
        print(f"[FAIL] {reason}", file=sys.stderr)
        raise SystemExit(code)


def decode(line):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON field")
        return obj
    row = json.loads(line, object_pairs_hook=unique)
    require(isinstance(row, dict), "expected a JSON object")
    return row


def read(path, limit):
    require(not path.is_symlink() and path.is_file(), "missing or symlinked " + path.name)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "empty or oversized " + path.name)
    return data


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def case_oracle():
    """Fixed driveway fixture, independent integer risk after the unsafe action is removed."""
    # Both benign hypotheses share losses. The protected alternative has 15% prior.
    losses = ((150_000, 250_000), (400_000, 20_000))
    risk = min(85 * benign + 15 * protected for benign, protected in losses) // 100

    def probe_gain(accuracy_permille):
        # Two complementary outcomes. Choose the cheaper safe action for each.
        posterior = sum(min(85 * p * benign + 15 * (1000 - p) * protected
                            for benign, protected in losses)
                        for p in (accuracy_permille, 1000 - accuracy_permille)) // 100_000
        return risk - posterior

    gain = probe_gain(950)
    shared_gain = probe_gain((950 + 500) // 2)  # Half the signal is uniform noise.
    act = "act:soft_verify"
    schedules = {
        "independent": ("execute_probe", "probe:side_camera_corroborate", "admissible", gain),
        "shared": ("act_now", act, "admissible", shared_gain),
        "compromised": ("act_now", act, "compromised_failure_domain", 0),
        "over_budget": ("act_now", act, "over_budget", 0),
        "wait": ("wait_or_watch", "expected_loss_above_act_ceiling_and_no_positive_net_probe",
                 "admissible", gain),
        "escalate": ("stop_and_escalate", "expected_loss_exceeds_stop_ceiling_escalate_to_operator",
                     "admissible", gain),
        "stale": ("abstain_stale_or_expired", "anchor_stale_resnapshot_required",
                  "not_evaluated", None),
    }
    return {
        name: dict(version=1, schedule=name, revision=3, nowNs=5_000_001 if name == "stale" else 1_000_000,
                   basis=CASE_BASIS, anchor=CASE_ANCHOR, decision=CASE_DECISIONS[name], replay=CASE_DECISIONS[name],
                   world=digest(b"world-envelope:v1"), protected="h:covert_intruder", authority=False,
                   recommendation=advice, selected=selected, sideProbe=probe, shared=name == "shared",
                   riskMicro=None if name == "stale" else risk, evoiMicro=value)
        for name, (advice, selected, probe, value) in schedules.items()
    }


def check_case_outcomes(rows):
    expected = case_oracle()
    require(rows.keys() == expected.keys(), "incomplete case schedule")
    for name, row in rows.items():
        # Compare JSON types too. In Python, zero and False otherwise compare equal.
        require(json.dumps(row, sort_keys=True) == json.dumps(expected[name], sort_keys=True),
                "incorrect case outcome for " + name)


def check_holdout_errors(report):
    """Check the public FSS-100 fixture at its declared point, including the Rust binding."""
    split = report["holdout"]
    point = report["fixed_operating_point"]
    ledger = report["holdout_error_ledger"]
    require(ledger["schema"] == "fss.evaluation.holdout_errors.v1"
            and ledger["threshold_ppm"] == split["fixed_threshold_ppm"] == point["threshold_ppm"] == 800000
            and ledger["manifest_digest"] == split["manifest_digest"]
            and ledger["fixed_point_digest"] == point["digest"]
            and split["report_digest"] == point["report_digest"] == report["report_digest"],
            "holdout error ledger has a different basis")
    expected = {
        "unmatched_event_ids": ["missed", "vehicle"],
        "below_threshold_event_ids": ["person-b"],
        "false_alert_candidate_ids": ["orphan", "person-fp", "wrong-class"],
        "not_observable_event_ids": ["hidden"],
    }
    require(all(ledger[key] == ids for key, ids in expected.items())
            and (point["true_positives"], point["false_negatives"], point["false_positives"]) == (1, 3, 3)
            and report["counts_full_matching"]["not_observable_truth_events"] == 1,
            "incorrect holdout miss, false alert or coverage exclusion")

    def encode_text(value):
        data = value.encode("utf-8")
        return len(data).to_bytes(8, "big") + data

    binding = bytearray(encode_text(ledger["schema"]))
    for key in ("manifest_digest", "fixed_point_digest"):
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", ledger[key]), "invalid holdout digest")
        binding.extend(b"\x01" + bytes.fromhex(ledger[key][7:]))
    for ids in expected.values():
        binding.extend(len(ids).to_bytes(8, "big"))
        for item in ids:
            binding.extend(encode_text(item))
    require(digest(binding) == ledger["digest"], "holdout error ledger digest mismatch")


CARGO_HEADER = re.compile(r"^\s*Running (?:unittests )?(\S+\.rs) \(")


def case_lines(text):
    """Normalize late Cargo stderr only within its own successful invocation."""
    lines = iter(text.splitlines())
    for target in CASE_ASSERTIONS:
        require(next(lines, None) == CASE_PREFIX + "BEGIN", "missing case start for " + target)
        body = []
        header = None
        for line in lines:
            if line == CASE_PREFIX + "END":
                break
            if match := CARGO_HEADER.match(line):
                path = match[1].replace("\\", "/")
                require(header is None and path.split("/")[-2:] == ["tests", target + ".rs"],
                        "unexpected case target for " + target)
                header = line
            else:
                body.append(line)
        else:
            require(False, "unterminated case target " + target)
        starts = [m[1] for line in body if (m := re.fullmatch(r"running (\d+) tests?", line))]
        results = [line for line in body if line.startswith("test result:")]
        require(header and len(starts) == len(results) == 1
                and results[0].startswith("test result: ok. " + starts[0] + " passed;"),
                "incomplete test harness for " + target)
        yield header
        yield from body
    require(next(lines, None) is None, "unexpected data after case targets")


def check_log(argv, log):
    text = log.decode("utf-8", errors="replace")
    require(not any(marker in text for marker in SECRET_MARKERS),
            "secret marker detected in diagnostic log", 3)
    if argv[0] == "python3":
        require(len(argv) == 2 and argv[1] in STATIC and STATIC[argv[1]] in text,
                "missing static check result")
        return
    if argv[0] == "run_media_probe_matrix":
        for marker in MEDIA_PROBE_MARKERS:
            require(marker in text, "missing fss-probe fixture result: " + marker)
    if argv[0] == "run_model_identity_and_absence":
        require("FOREIGN-MODEL-RUNTIME ABSENCE: proven" in text and '"verdict": "pass"' in text,
                "missing foreign-model-runtime absence proof")

    # A matching argv alone cannot distinguish an unexecuted suite or all-filtered run.
    # Cargo prints a Running header followed by the harness result for each selected target.
    expected = [argv[i + 1] for i, token in enumerate(argv) if token == "--test"]
    expected.extend(["lib"] * argv.count("--lib"))
    require(bool(expected), "invalid Cargo target set")
    case = "--frame-case-targets" in argv or bool(CASE_ASSERTIONS.keys() & set(expected))
    if case:
        require(expected == list(CASE_ASSERTIONS) and "--frame-case-targets" in argv and "--show-output" in argv,
                "incomplete investigation case target set")
    outcomes = {}
    remaining = Counter(expected)
    current = None
    assertions = set()
    holdout = None
    for line in (case_lines(text) if case else text.splitlines()):
        header = CARGO_HEADER.match(line)
        if header:
            path = header[1].replace("\\", "/")
            target = "lib" if path.endswith("src/lib.rs") else Path(path).stem
            require(current is None and remaining[target] > 0, "unexpected Cargo target " + target)
            current = target
            assertions.clear()
        elif passed := re.fullmatch(r"test (.+) \.\.\. ok", line):
            require(current and passed[1] not in assertions, "duplicate or unscoped test result")
            assertions.add(passed[1])
        elif case and re.match(r"test .+ \.\.\. ", line):
            require(False, "unexpected case assertion result")
        elif line.startswith(CASE_PREFIX):
            require(current == SCHEDULER and len(line) <= 2048, "unscoped or oversized case result")
            row = decode(line[len(CASE_PREFIX):])
            schedule = row["schedule"]
            require(schedule in CASE_DECISIONS and schedule not in outcomes, "unexpected case schedule")
            outcomes[schedule] = row
        elif line.startswith("FSS-100 "):
            require(current == "evaluation_cli" and holdout is None,
                    "duplicate or unscoped holdout evidence")
            holdout = decode(line[len("FSS-100 "):])
        elif line.startswith("test result:"):
            count = re.match(r"test result: ok\. ([1-9]\d*) passed; 0 failed; \d+ ignored; "
                             r"\d+ measured; 0 filtered out;", line)
            require(current and count and int(count[1]) == len(assertions),
                    "missing, filtered or failed assertions for " + str(current))
            if case:
                require("; 0 ignored; 0 measured;" in count[0] and CASE_ASSERTIONS[current] <= assertions,
                        "skipped or missing case assertions in " + current)
                if current == SCHEDULER:
                    check_case_outcomes(outcomes)
            if current == "evaluation_cli":
                require("holdout_records_every_fixed_threshold_error_without_exposing_split_keys"
                        in assertions and holdout is not None, "missing executed holdout evidence")
                check_holdout_errors(holdout)
            remaining[current] -= 1
            if remaining[current] == 0:
                del remaining[current]
            current = None
    require(not remaining, "missing test executions: " + ", ".join(sorted(remaining)))


def steps(tokens):
    """Decode length-prefixed argv directly from the shell runner's declarations."""
    plan = []
    while tokens:
        size = int(tokens[0])
        require(3 <= size < len(tokens), "invalid step size")
        plan.append((tokens[1], tokens[2], tokens[3:size + 1]))
        tokens = tokens[size + 1:]
    return plan


def source_check(receipt, full):
    require(receipt["cargoLockDigest"] == digest((ROOT / "Cargo.lock").read_bytes()),
            "Cargo.lock differs")
    toolchain = re.search(r'^channel\s*=\s*"([^"]+)"', (ROOT / "rust-toolchain.toml").read_text(), re.M)
    require(toolchain and toolchain[1] == receipt["toolchain"], "toolchain differs")
    require(receipt["sourceCommit"].startswith("git:") and receipt["sourceTree"].startswith("git-tree:"),
            "invalid source identity")
    if not full:
        return  # static-only checks may run in an unversioned development export
    for key, prefix, rev in [("sourceCommit", "git:", "HEAD"), ("sourceTree", "git-tree:", "HEAD^{tree}")]:
        value = subprocess.check_output(["git", "rev-parse", rev], cwd=ROOT, text=True).strip()
        require(receipt[key] == prefix + value, "mismatched " + key)
    sibling = os.environ.get("FSS_DSR_SIBLING_CLOSURE_DIGEST") or subprocess.check_output(
        [sys.executable, "scripts/sibling_closure.py", str(ROOT)], cwd=ROOT, text=True).strip()
    require(re.fullmatch("sha256:[a-f0-9]{64}", sibling) and receipt["siblingClosureDigest"] == sibling,
            "sibling closure differs")
    audit = subprocess.check_output([sys.executable, "scripts/manifest_audit.py"], cwd=ROOT, text=True)
    require(receipt.get("artifactManifestDigest") and
            "effectiveRoot=" + receipt["artifactManifestDigest"] in audit.splitlines(),
            "source manifest differs")


def verify(lane, path, allow_static, plan):
    lane_id = "QL-" + lane.upper() + "-001"
    receipt = decode(read(path, 1024 * 1024))
    require(receipt["schema"] == "fss.release_qualification_receipt.v1" and
            receipt["laneId"] == lane_id, "wrong schema or lane")
    require(receipt["status"] == "passed", "non-passing receipt status", 1)
    commands = receipt["commands"]
    directory = path.parent
    rows = [decode(line) for line in read(directory / f"{lane}-steps.jsonl", 1024 * 1024).splitlines()]
    recorded = [decode(line) for line in read(directory / "commands.jsonl", 1024 * 1024).splitlines()]
    require(isinstance(commands, list) and len(rows) == len(commands), "command count differs")
    require(len(recorded) == len(commands), "producer command count differs")
    full = len(rows) == len(plan)
    require(full or (allow_static and len(rows) == 2), f"incomplete {lane_id} receipt")
    require(len(plan) == (10 if lane == "agent" else 8)
            and len({step for step, _, _ in plan}) == len(plan)
            and {pillar for _, pillar, _ in plan} == PILLARS[lane], "invalid lane contract")
    if lane == "agent":
        require(any(step == CASE_STEP and pillar == "contingent_planning_and_effects"
                    and SCHEDULER in argv for step, pillar, argv in plan), "missing case step")
    run_start = time.monotonic_ns()
    total_bytes = 0
    for row, cmd, original, (step, pillar, argv) in zip(rows, commands, recorded, plan):
        start = time.monotonic_ns()
        require(row["laneId"] == lane_id and row["stepId"] == step and row["pillar"] == pillar,
                "incorrect identity or pillar at " + step)
        if "id" in cmd:
            require(cmd["id"] == step, "incorrect receipt command id at " + step)
        require(row["argv"] == cmd["argv"] == argv, "incorrect command at " + step)
        require(row["status"] == cmd["status"] == "passed", "non-passing status at " + step, 1)
        name = row["logFile"]
        require(isinstance(name, str) and name and not any(c in name for c in ("/", "\\", "..")),
                "unsafe step log filename")
        log = directory / name
        require(not log.is_symlink() and log.is_file() and log.resolve().parent == directory.resolve(),
                "missing or escaped step log artifact")
        require(name == step + ".log", "wrong log filename")
        data = read(log, 64 * 1024 * 1024)
        total_bytes += len(data)
        require(row["outputDigest"] == cmd["outputDigest"] == digest(data), "log digest mismatch")
        check_log(argv, data)
        require(original == dict(cmd, id=step), "producer command differs at " + step)
        print(f"[verified] {step} bytes={len(data)} elapsed_ns={time.monotonic_ns() - start}")
    source_check(receipt, full)
    total_elapsed_ns = time.monotonic_ns() - run_start
    peak_rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(
        f"[resource-bounds] lane={lane_id} steps={len(rows)} total_bytes={total_bytes} "
        f"total_elapsed_ns={total_elapsed_ns} peak_rss_kib={peak_rss_kib} max_log_bytes={64 * 1024 * 1024}"
    )
    scope = "full-5-pillar" if full else "static-only"
    print(f"[PASS] {lane_id} standalone verifier ({scope}): {len(rows)} steps, all digests verified")


if __name__ == "__main__":
    try:
        if sys.argv[1] == "check-log":
            check_log(sys.argv[3:], read(Path(sys.argv[2]), 64 * 1024 * 1024))
        else:
            verify(sys.argv[1], Path(sys.argv[2]), sys.argv[3] == "1", steps(sys.argv[4:]))
    except (ValueError, TypeError, IndexError, AttributeError, KeyError, OSError,
            subprocess.CalledProcessError) as error:
        require(False, "unverifiable lane evidence: " + type(error).__name__)
