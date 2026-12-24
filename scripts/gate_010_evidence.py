"""Admit the retained walking-skeleton proofs consumed by WPQ-010, GATE-010 and GATE-050.

A gate is local to one clean Git input. Keep a separate contract for each
producer's selected harnesses. Never discover the selection from a log
or execute a command supplied by a receipt.
"""
from __future__ import annotations

from graphlib import TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

from .check_cargo_tests import parse
from .qualification_receipt import atomic_write_bytes, read_bundle_bytes
from .tree_admission_check import check_tree


# Each stage names its expected owner followed by its integration test targets.
# The one library stage selects fss_cmd::. Empty selections are static checks.
STAGES = {
    "doc-003": {
        "d003-01-reference-walking-skeleton": (
            "fss-reference virtual_clock_source_contract reference_deployment_contract "
            "reference_deployment_recovery_contract reference_deployment_tamper_contract "
            "doctor0_deployment_inspect doctor_deployment_contract"),
        "d003-02-cli-lab-pipeline-capstone": "fss-cli lab_pipeline",
    },
    "test-replay-001": {
        "tr-01-decision-fingerprint": "",
        "tr-02-core-digest-and-replay-guard": (
            "fss-core canonical_digest_contract contract_basis_contract effect_replay_guard_contract"),
        "tr-03-ledger-replay-and-oracle": (
            "fss-ledger current_snapshot_replay_contract fss_102_replay_cursor_contract ledger_oracle_contract"),
        "tr-04-publication-replay-bundles": "fss-publication replay_bundle_contract packet_replay_format_family",
        "tr-05-reference-golden-and-follow-replay": (
            "fss-reference adapter_replay_contract activity_replay_contract follow_replay_contract "
            "fss_199_one_version_replay_contract replay_admission_contract watch_coverage_golden "
            "recording_replay_contract"),
        "tr-06-cli-cold-replay": (
            "fss-cli archive_replay_process replay_dwell_cli recording_replay_query_contract"),
    },
    "wpq-010": {
        "wpq010-01-static": "",
        "wpq010-02-retained-proofs": "",
        "wpq010-03-runtime-asupersync": (
            "fss-runtime asupersync_admission_contract cancellation_completion_contract "
            "authority_scope_contract doc_050_semantic_subject_fabric_contract lab_schedule_exploration"),
        "wpq010-04-core-contracts": "fss-core contract_property_family canonical_digest_contract",
        "wpq010-05-ledger-oracle": "fss-ledger ledger_oracle_contract evidence_delta_batch_v1_contract",
        "wpq010-06-spool-and-pub": "fss-object staging_spool_contract staging_spool_io_faults",
        "wpq010-07-publication-replay": (
            "fss-publication root_last_publication_contract local_publication_io_faults "
            "local_discard_orphaned_staging process_death_crash_harness replay_bundle_contract "
            "packet_replay_format_family"),
        "wpq010-08-reference-world": (
            "fss-reference virtual_clock_source_contract encoded_camera_fixture_contract "
            "packet_fault_injector_contract mock_model_contract reference_deployment_contract "
            "reference_deployment_recovery_contract"),
    },
    "gate-010": {
        "g010-01-constitutional": "",
        "g010-02-prereqs": "",
        "g010-03-test-contract-001": "fss-core contract_property_family",
        "g010-04-slo-quiescence-001": "fss-qual-sim slo_quiescence_001_qualification_contract",
        "g010-05-adapters-and-doctor": (
            "fss-reference adapter_replay_contract file_ingest_fault_contract "
            "doctor0_deployment_inspect doctor_deployment_contract"),
        "g010-06-cli-walking-skeleton": "fss-cli lab_pipeline doctor_cli_contract status_real_root",
    },
}

OWNERS = {
    "doc-003": ("docId", "5.3"),
    "test-replay-001": ("testFamilyId", "28.2"),
    "wpq-010": ("wpqId", "7.9"),
}

# GATE-010 consumes eight schemas. The coverage witness has its own owner.
SCHEMAS = {
    "schema-sensor-capsule-001": (5, "sensor_capsule", "fss-core sensor_capsule_contract schema_rows_contract"),
    "schema-event-hypothesis-001": (6, "event_hypothesis", (
        "fss-core event_revision_contract event_lineage_contract event_store_contract test_event_contract")),
    "schema-operation-receipt-001": (8, "operation_receipt",
        "fss-core effect_schema_contract effect_replay_guard_contract", "fss-reference durable_effect_contract"),
    "schema-evidence-anchor-001": (10, "evidence_anchor",
        "fss-core canonical_digest_contract contract_property_family",
        "fss-ledger evidence_delta_batch_v1_contract"),
    "schema-evidence-delta-001": (18, "evidence_delta_batch",
        "fss-ledger evidence_delta_batch_v1_contract ledger_oracle_contract"),
    "schema-capabilities-001": (54, "capabilities", "fss-core capability_rows_contract", "fss-cli lib"),
    "schema-doctor-001": (55, "doctor", "fss-reference doctor_deployment_contract",
                          "fss-cli doctor_cli_contract doctor_real_root"),
    "schema-status-001": (56, "status", "fss-cli status_real_root"),
}
SCHEMA_PRODUCERS = {
    **SCHEMAS,
    "schema-coverage-witness-001": (11, "coverage_witness", "fss-core coverage_witness_canonical",
                                    "fss-reference watch_coverage_golden decode_gap_coverage_contract"),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def decode(data):
    def distinct(pairs):
        row = dict(pairs)
        require(len(row) == len(pairs), "duplicate gate JSON field")
        return row

    def invalid(_):
        raise ValueError("non-finite gate value")

    row = json.loads(data, object_pairs_hook=distinct, parse_constant=invalid)
    require(isinstance(row, dict), "expected a gate JSON object")
    return row


def read(root, path, limit=1024 * 1024):
    try:
        return read_bundle_bytes(root, path.relative_to(root), limit=limit)
    except OSError as exc:
        raise ValueError(f"missing or unreadable proof {path.name}") from exc


def identity(root):
    report = check_tree(root, require_git_clean=True)
    require(report["clean_tree"] and report["source_kind"] == "git_checkout"
            and report["git_commit_sha"] and report["git_tree_sha256"] and report["manifest_root_sha256"],
            "gate needs a clean Git source with a valid effective manifest")
    channel = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    return {"sourceAnchor": "git:" + report["git_commit_sha"],
            "sourceTree": "git-tree:" + report["git_tree_sha256"],
            "manifestRoot": report["manifest_root_sha256"],
            "cargoLockDigest": digest(read(root, root / "Cargo.lock")), "toolchainChannel": channel}


def recheck(root, anchor):
    source = identity(root)
    require(source == decode(os.environ["FSS_GATE_SOURCE"]) and source["sourceAnchor"] == anchor,
            "source changed during gate execution")
    return source


def constitution(log):
    found = re.findall(rb"^constitutionDigest=(sha256:[0-9a-f]{64})$", log, re.M)
    require(len(found) == 1 and b"status=passed" in log.splitlines(), "missing schema constitution")
    return found[0].decode()


def cargo_counts(log, targets):
    # The existing campaign reader ties each result to a Cargo header, a positive
    # start count, individual passed assertions and one successful libtest tail.
    text = log.decode("utf-8")
    results = parse(text, targets)
    require(len(re.findall(r"^test .+ \.\.\. ", text, re.M)) ==
            sum(len(names) for names, _ in results.values()), "extra or failed gate assertion")
    for target, (names, filtered) in results.items():
        if target == "lib":
            require(all("fss_cmd::" in name for name in names), "unexpected CLI library selection")
        else:
            require(filtered == 0, "filtered gate assertions")
    return sum(len(names) for names, _ in results.values()), len(results)


def latest(root, slug, kind="summary"):
    base = root / "qualification-artifacts" / slug
    paths = sorted(base.glob(kind + "_*.json"))
    require(paths, "missing retained " + slug)
    path = paths[-1]
    stamp = path.stem.removeprefix(kind + "_")
    require(re.fullmatch(r"\d{8}T\d{6}Z", stamp), "invalid timestamp for " + slug)
    raw = read(root, path)
    doc = decode(raw)
    run = base / ("run_" + stamp)
    require(doc.get("timestampUtc") == stamp and max(base.glob("run_*"), default=None) == run,
            "stale or superseded " + slug)
    return path, raw, doc, run


def count(row, field, expected):
    value = row.get(field)
    require(type(value) is int and value == expected, "invalid " + field)


def exact(left, right):
    # Python object equality would admit True, 1.0 and 1 interchangeably.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def verify_python_tests(log):
    require(len(re.findall(rb"^Ran ", log, re.M)) == 1
            and not re.search(rb"^(FAILED|ERROR|FAIL)(?:\b|:)", log, re.M)
            and re.search(rb"^Ran [1-9]\d* tests? in \d+(?:\.\d+)?s\n\nOK\s*\Z", log, re.M),
            "missing or incomplete Python tests")


def verify_wp_inputs(root, run, source, children, closed):
    original = decode(read(root, run / "wpq010-02-retained-proofs.json"))
    expected = {"head": source["sourceAnchor"], "cargoLockDigest": source["cargoLockDigest"],
                "closedChildCount": closed, "prereqProofs": children}
    for name, key in (("doc-003", "doc003"), ("test-replay-001", "testReplay001")):
        expected[key + "SummaryPath"] = children[name]["path"]
        expected[key + "BundleSha256"] = children[name]["bundleSha256"]
    require(exact(original, expected), "WPQ-010 inputs changed after admission")
    return original


def verify_walk_inputs(root, run, decision):
    original = decode(read(root, run / "g010-02-prereqs.json"))
    expected = dict(decision["generations"])
    for field in ("closedBlockingDependencies", "blockingDependencyIds", "prereqProofs"):
        expected[field] = decision[field]
    require(exact(original, expected), "GATE-010 inputs changed after admission")


WALK_FAULTS = {
    "tamper_detected": "decisionDigest mismatch (tamper detected)",
    "missing_prereq_rejected": "incomplete blocking prerequisite closure",
    "cargo_lock_drift_rejected": "Cargo.lock digest drift",
    "overclaimed_readiness_rejected": "forbidden overclaimed readiness cells: ['live_camera_hardware_qualified']",
}


def walk_event(key, phase, anchor, expected, actual, elapsed, data, repro):
    require(type(elapsed) is int and elapsed >= 0, "invalid event duration")
    return {
        "test_id": key, "phase": phase, "seed": "0x6A7E0010",
        "schedule_id": "gate-010-walking-skeleton-v1", "anchor_root": anchor,
        "authority_scope": "gate-010:deterministic-walking-skeleton-t0",
        "generations": {"gate": "GATE-010", "toolchain": "pinned-nightly"},
        "expected_outcome": expected, "actual_outcome": actual, "duration_ms": elapsed,
        "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": digest(data), "failure_identity": "none", "repro_cmd": repro,
    }


def record_walk_event(path, event):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(event, separators=(",", ":")) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def walk_fault_log(faults, decision_digest):
    require([name for name, _ in faults] == list(WALK_FAULTS), "incomplete GATE-010 fault matrix")
    lines = []
    for name, errors in faults:
        reason = WALK_FAULTS[name]
        require(reason in errors, "GATE-010 verifier missed " + name)
        lines.append(f"[FAULT-OK] {name}: {reason}\n")
    lines.append("decisionDigest=" + decision_digest + "\n")
    return "".join(lines).encode()


def verify_walk_publication(final, anchor, log, decision_digest):
    # Match the reason for each individual rejection.
    require(isinstance(decision_digest, str) and re.fullmatch("sha256:[0-9a-f]{64}", decision_digest),
            "invalid decision digest")
    expected = "".join(f"[FAULT-OK] {k}: {v}\n" for k, v in WALK_FAULTS.items())
    require(log == (expected + "decisionDigest=" + decision_digest + "\n").encode(),
            "incomplete or unrelated GATE-010 fault log")
    outcome = "passed:nominal_plus_4_faults"
    event = walk_event("g010-07-decision-verify", "decision_emission_and_fault_matrix", anchor,
                       outcome, outcome, final.get("duration_ms"), log, walk_scope()["reproCmd"])
    require(exact(final, event), "invalid GATE-010 publication record")


def verify_stages(root, slug, run, doc, plan, anchor, schema, shared="", *, decision_digest=None):
    # Derive paths from the admitted plan. Earlier producers wrote absolute
    # names. Neither absolute nor relative declarations may redirect a read.
    name = slug if slug in SCHEMA_PRODUCERS else slug.replace("-", "_")
    event_file = run / (name + "_events.jsonl")
    require(root / doc["eventsJsonl"] == event_file, "wrong events path for " + slug)
    event_bytes = read(root, event_file)
    lines = event_bytes.splitlines()
    count(doc, "stages", len(plan))
    walk = slug == "gate-010"
    require(len(lines) == len(plan) + int(walk), "wrong stage count for " + slug)
    hashes = []
    tests = suites = 0
    for (key, command), line in zip(plan.items(), lines[:len(plan)], strict=True):
        event = decode(line)
        log = read(root, run / (key + ".log"), 64 * 1024 * 1024)
        require(event["test_id"] == key and event["anchor_root"] == anchor
                and event["failure_identity"] == "none" and event["artifact_hash"] == digest(log),
                "wrong stage identity or log hash for " + key)
        for field, value in (("log_bytes", len(log)), ("network_calls", 0), ("unsafe_blocks", 0)):
            count(event["resource_vector"], field, value)
        if command:
            owner, *targets = command.split()
            args = " --lib -- fss_cmd::" if targets == ["lib"] else "".join(
                " --test " + target for target in targets)
            if key in {"d003-02-cli-lab-pipeline-capstone", "tr-06-cli-cold-replay",
                       "g010-06-cli-walking-skeleton"}:
                args += " -- --test-threads=2"
            require(event["repro_cmd"] == "cargo --offline test --locked -p " + owner + args,
                    "different selection for " + key)
            passed, runs = cargo_counts(log, targets)
            expected = f"passed:{runs}_suites"
            actual = f"passed:{passed}_tests_{runs}_suites"
            tests += passed
            suites += runs
        else:
            require(log.strip(), "empty proof for " + key)
            if key in {"wpq010-01-static", "g010-01-constitutional"}:
                require(constitution(log) == schema, "different constitution for " + key)
            elif key == "tr-01-decision-fingerprint":
                verify_python_tests(log)
            expected = actual = "passed"
        require(event["expected_outcome"] == expected and event["actual_outcome"] == actual,
                "wrong outcome for " + key)
        hashes.append(event["artifact_hash"])
    count(doc, "compiledRustTestsPassed", tests)
    count(doc, "compiledRustSuitesPassed", suites)
    require(doc["bundleSha256"] == digest((shared + "".join(hashes)).encode()),
            "different bundle digest for " + slug)
    # The first six stage hashes determine the decision. The seventh
    # binds that decision to the four refusals and must exist before publication.
    if walk:
        log = read(root, run / "g010-07-decision-verify.log")
        verify_walk_publication(decode(lines[-1]), anchor, log, decision_digest)
    return digest(event_bytes)


def verify_summary(root, slug, run, doc, source, schema, *, children=None):
    require(doc.get("status") == "passed" and doc.get("anchorRoot") == source["sourceAnchor"]
            and doc.get("sourceBasis") == source, "stale or unbound retained proof for " + slug)
    require(run == root / "qualification-artifacts" / slug / ("run_" + doc["timestampUtc"]),
            "wrong proof directory for " + slug)
    shared = ""
    if slug in SCHEMA_PRODUCERS:
        suffix, name, *selections = SCHEMA_PRODUCERS[slug]
        kind, owner = "schemaId", f"30.{suffix}"
        require(doc["schemaName"] == "fss." + name + ".v1", "wrong schema " + slug)
        plan = {f"{slug}-{i:02d}-{cmd.split()[0]}": cmd for i, cmd in enumerate(selections, 1)}
        directory = run.parents[1] / "gate010-schemas-shared" / run.name
        checks = read(root, directory / "schema_validate.log")
        tests = read(root, directory / "schema_python_tests.log")
        shared = digest(checks + tests)
        require(doc["sharedConstitutionDigest"] == shared and constitution(checks) == schema,
                "missing or inconsistent shared schema checks for " + slug)
        verify_python_tests(tests)
    else:
        kind, owner = OWNERS[slug]
        plan = STAGES[slug]
    require(doc[kind] == slug.upper() and doc["beadId"] == "fss-x4a." + owner,
            "wrong proof owner for " + slug)
    stream = verify_stages(root, slug, run, doc, plan, source["sourceAnchor"], schema, shared)
    if slug == "wpq-010":
        require(doc["cargoLockDigest"] == source["cargoLockDigest"] and exact(doc["prereqProofs"], children),
                "stale nested WPQ-010 proofs")
        count(doc, "closedChildCount", len(blockers(root, "fss-x4a.7.9")))
        verify_wp_inputs(root, run, source, children, doc["closedChildCount"])
        for name, key in (("doc-003", "doc003"), ("test-replay-001", "testReplay001")):
            require(doc[key + "BundleSha256"] == children[name]["bundleSha256"],
                    "wrong WPQ-010 bundle for " + name)
    return stream


def publish_summary(root, slug, path, doc, *, schema=None, children=None):
    """Verify the same inputs as a later consumer, before publishing a passing summary."""
    require(slug in SCHEMA_PRODUCERS or slug in OWNERS, "unknown proof owner")
    stamp = doc["timestampUtc"]
    base = root / "qualification-artifacts" / slug
    run = base / ("run_" + stamp)
    require(re.fullmatch(r"\d{8}T\d{6}Z", stamp) and Path(path) == base / ("summary_" + stamp + ".json"),
            "wrong summary path for " + slug)
    if slug in SCHEMA_PRODUCERS:
        checks = run.parents[1] / "gate010-schemas-shared" / run.name / "schema_validate.log"
        schema = constitution(read(root, checks))
    verify_summary(root, slug, run, doc, doc["sourceBasis"], schema, children=children)
    require(doc["sourceBasis"] == recheck(root, doc["anchorRoot"]), "proof generation changed")
    require(max(base.glob("run_*"), default=None) == run, "superseded proof for " + slug)
    atomic_write_bytes(path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())


def summary(root, slug, source, schema, *, children=None):
    path, raw, doc, run = latest(root, slug)
    stream = verify_summary(root, slug, run, doc, source, schema, children=children)
    return {"path": path.relative_to(root).as_posix(), "sha256": digest(raw), "eventsSha256": stream,
            **{key: doc[key] for key in ("bundleSha256", "compiledRustTestsPassed", "compiledRustSuitesPassed")}}


def prerequisites(root, source, schema, *, replay_only=False):
    rows = {key: summary(root, key, source, schema) for key in ("doc-003", "test-replay-001")}
    if not replay_only:
        rows["wpq-010"] = summary(root, "wpq-010", source, schema, children=rows)
        for slug in SCHEMAS:
            rows[slug] = summary(root, slug, source, schema)
    return rows


def blockers(root, owner, snapshot=None):
    """Compare the active dependency set with the exact committed tracker."""
    floor = {"fss-x4a.7.9": 13, "fss-x4a.2.2": 24, "fss-x4a.2.6": 14}
    statuses = {}
    edges = {}
    with (root / ".beads/issues.jsonl").open("rb") as stream:
        for line in stream:
            issue = decode(line)
            key = issue["id"]
            require(key not in statuses, "duplicate tracker identity")
            statuses[key] = issue["status"]
            edges[key] = [d["depends_on_id"] for d in issue.get("dependencies", ())
                          if d["type"] == "blocks"]
    names = edges.get(owner, [])
    require(len(set(names)) == len(names) >= floor[owner], "incomplete tracked dependency set for " + owner)
    # The live snapshot lists only direct edges. A previously closed
    # prerequisite may itself depend on a subsequently reopened task.
    pending = [owner]
    required = {}
    while pending:
        node = pending.pop()
        if node in required:
            continue
        children = edges.get(node, [])
        require(len(children) == len(set(children)), "duplicate blocking dependency for " + node)
        required[node] = children
        pending.extend(children)
    TopologicalSorter(required).prepare()
    missing = sorted(key for key in required if key != owner and statuses.get(key) != "closed")
    require(not missing, owner + " has open blocking dependencies: " + ", ".join(missing))
    if snapshot is not None:
        deps = [d for d in snapshot["dependencies"] if d["dependency_type"] == "blocks"]
        require(snapshot["id"] == owner and all(d["status"] == "closed" for d in deps)
                and sorted(d["id"] for d in deps) == sorted(names), "uncommitted dependency drift for " + owner)
    return sorted(names)


WALK_CLAIMS = (
    "t0_virtual_source_to_capsule_to_event_to_prepared_alert_to_receipt",
    "deterministic_replay_and_decision_fingerprints",
    "root_last_publication_and_29_row_crash_cancellation_matrix",
    "idempotent_duplicate_intent_and_commit_guard",
    "read_only_doctor_detection_of_staged_orphaned_and_indeterminate_state",
    "slo_quiescence_001_zero_residual_owned_tasks_and_descriptors",
)


def walk_scope():
    """The writer and every later reader must agree on the limits of this decision."""
    return {
        "gateId": "GATE-010",
        "beadId": "fss-x4a.2.2",
        "title": "Deterministic walking skeleton",
        "verdict": "passed_narrow_with_exclusions",
        "scope": "deterministic_walking_skeleton_t0_narrow_with_exclusions",
        "enumeratedClaimCells": list(WALK_CLAIMS),
        "negativeEvidenceAndExclusions": [
            "Live UVC, RTSP, ONVIF and DJI camera acquisition requires GATE-020, GATE-030 and GATE-100.",
            "Real GPU and live VLM inference remain outside this run. See GATE-050.",
            "Remote S3, R2 and B2 archive endurance requires GATE-040.",
            "Native macOS and Windows qualification each require their own receipts.",
            "These stages do not run Lean or TLC. Formal evidence requires a separate verified run.",
        ],
        "residualRisks": [
            "Local qualification binds Cargo.lock and the schema constitution. Rerun after either changes.",
            "Hardware and platform release gates remain open until their respective proofs pass.",
        ],
        "expiryTriggers": [
            "the admitted Git generation or any stage in its retained proofs changes",
            "Cargo.lock digest changes",
            "schema constitutionDigest changes",
            "rust-toolchain.toml pinned channel changes",
            "any direct or transitive GATE-010 prerequisite reopens",
        ],
        "publicClaimConsequences": (
            "Only the listed T0 checks passed on this host. Live cameras, GPU, cloud and release readiness "
            "remain outside this decision."
        ),
        "safeNextAction": (
            "Proceed to GATE-040, GATE-050, GATE-060 and GATE-070 after resolving REG-DECISION-CARDS-001 "
            "and their explicit prerequisites."
        ),
        "reproCmd": "bash scripts/e2e/gate_010_deterministic_walking_skeleton.sh",
    }


def verify_walk_scope(decision):
    for key, expected in walk_scope().items():
        require(decision.get(key) == expected, "wrong GATE-010 claim scope for " + key)


def walk_digest(decision):
    body = {k: v for k, v in decision.items() if k != "decisionDigest"}
    return digest(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False).encode())


def verify_walk(root, decision, source, schema):
    """Check the underlying bytes both at publication and at GATE-050 admission."""
    verify_walk_scope(decision)
    require(decision.get("decisionDigest") == walk_digest(decision), "invalid GATE-010 decision digest")
    require(set(decision) == set(walk_scope()) | {
        "timestampUtc", "generations", "closedBlockingDependencies", "blockingDependencyIds",
        "prereqProofs", "liveVerification", "decisionDigest",
    }, "unexpected GATE-010 decision fields")
    require(decision["generations"] == {**source, "constitutionDigest": schema},
            "different walking-skeleton generation")
    deps = blockers(root, "fss-x4a.2.2")
    count(decision, "closedBlockingDependencies", len(deps))
    require(decision["blockingDependencyIds"] == deps, "changed walking-skeleton prerequisites")
    stamps = prerequisites(root, source, schema)
    require(exact(decision["prereqProofs"], stamps), "changed walking-skeleton proof bytes")
    stamp = decision["timestampUtc"]
    require(re.fullmatch(r"\d{8}T\d{6}Z", stamp), "invalid GATE-010 timestamp")
    run = root / "qualification-artifacts/gate-010" / ("run_" + stamp)
    verify_walk_inputs(root, run, decision)
    return verify_stages(root, "gate-010", run, decision["liveVerification"], STAGES["gate-010"],
                         source["sourceAnchor"], schema, decision_digest=decision["decisionDigest"])


ROUTING = {
    "fss-core": "decision_card_contract schema_decision_card_v1_contract",
    "fss-model-ir": "fss_148_model_decision_cards_contract",
    "fss-reference": "fss_150_model_scheduler_contract",
    "fss-tensor": "model_inv_008_hard_resource_envelopes test_model_host_001_proof_family",
}
MODEL = {
    "fss-model-ir": "fss_148_model_decision_cards_contract",
    "fss-tensor": ("model_inv_008_hard_resource_envelopes test_model_host_001_proof_family "
                   "fss_120_source_to_tensor_lineage_contract"),
    "fss-reference": "fss_150_model_scheduler_contract planned_scalar_contract",
    "fss-object": "model_package_contract model_license_policy_contract",
}


def routing_scope():
    """The planned routing contract carries no execution result."""
    return {
        "decisionCardId": "DEC-MODEL-ROUTE-001",
        "beadId": "fss-x4a.30.108.9",
        "title": "Kernel/device/model specialization routing Decision Card",
        "hardClamp": "model/numeric/shape generation compatibility",
        "safeFallback": "CPU scalar/reference path",
        "promotion": "shadow-first with paired outcome evidence and rollback root",
        "reproCmd": "bash scripts/e2e/dec_model_route_001_and_gate_050.sh dec",
    }


def model_stages(root, run, doc, anchor, *, live=False):
    if not live:
        scope = routing_scope()
        require(set(doc) == set(scope) | {"timestampUtc", "anchorRoot", "sourceBasis", "eventsJsonl", "status",
                                          "compiledRustTestsPassed", "compiledRustSuitesPassed", "bundleSha256"}
                and doc["status"] == "passed"
                and all(doc[k] == v for k, v in scope.items())
                and doc["anchorRoot"] == anchor and doc["sourceBasis"]["sourceAnchor"] == anchor
                and run.name == "run_" + doc["timestampUtc"], "different routing decision")
    plan = MODEL if live else ROUTING
    path = run / ("gate_050_events.jsonl" if live else "dec_model_route_001_events.jsonl")
    require(root / doc["eventsJsonl"] == path, "wrong model events path")
    data = read(root, path)
    hashes = []
    total = suites = 0
    for (owner, selection), line in zip(plan.items(), data.splitlines(), strict=True):
        event = decode(line)
        targets = selection.split()
        log = read(root, run / (("g050-03-" if live else "") + owner + ".log"), 64 * 1024 * 1024)
        require(event["stage"] == owner and event["anchor"] == anchor
                and event["args"] == " ".join("--test " + name for name in targets)
                and event["artifact_hash"] == digest(log), "wrong model stage " + owner)
        passed, runs = cargo_counts(log, targets)
        count(event, "passed", passed)
        count(event, "suites", runs)
        total += passed
        suites += runs
        hashes.append(event["artifact_hash"])
    count(doc, "compiledRustTestsPassed", total)
    count(doc, "compiledRustSuitesPassed", suites)
    if live:
        count(doc, "stages", len(plan))
    require(doc["bundleSha256"] == digest("".join(hashes).encode()), "model bundle mismatch")
    return digest(data)


def model_lane(root, source, schema):
    run = max((root / "qualification-artifacts/ql-model-001").glob("run_*"), default=None)
    require(run and re.fullmatch(r"run_\d{8}T\d{6}Z", run.name), "missing model lane run")
    path = run / "model-receipt.json"
    raw = read(root, path)
    doc = decode(raw)
    require(doc["status"] == "passed" and doc["laneId"] == "QL-MODEL-001"
            and doc["sourceCommit"] == source["sourceAnchor"] and doc["sourceTree"] == source["sourceTree"]
            and doc["toolchain"] == source["toolchainChannel"]
            and doc["cargoLockDigest"] == source["cargoLockDigest"], "stale model lane receipt")
    # The lane owns its exact eight commands, sibling closure, effective
    # manifest, harnesses and logs. Never use its static-only option here.
    verifier = Path(__file__).resolve().parent / "lanes/model.sh"
    try:
        # model.sh execs the read-only verifier. This limit applies only
        # to replaying existing evidence, never to a model build or test.
        subprocess.run(["bash", str(verifier), "--verify-receipt", str(path)],
                       cwd=root, check=True, timeout=180)
    except subprocess.TimeoutExpired as error:
        raise ValueError("model receipt verification exceeded 180 seconds") from error
    require(raw == read(root, path)
            and constitution(read(root, run / "mod-01-schema-constitution.log")) == schema,
            "model receipt changed or constitution differs")
    return {"path": path.relative_to(root).as_posix(), "sha256": digest(raw), "stepCount": len(doc["commands"])}


def model_prerequisites(root, source, schema):
    receipt = model_lane(root, source, schema)
    route, raw, doc, run = latest(root, "dec-model-route-001")
    require(doc["sourceBasis"] == source, "stale model routing summary")
    stream = model_stages(root, run, doc, source["sourceAnchor"])
    routing = {"path": route.relative_to(root).as_posix(), "sha256": digest(raw),
               "bundleSha256": doc["bundleSha256"], "eventsSha256": stream}
    path, raw, decision, _ = latest(root, "gate-010", "decision")
    stream = verify_walk(root, decision, source, schema)
    walk = {"path": path.relative_to(root).as_posix(), "sha256": digest(raw),
            "decisionDigest": decision["decisionDigest"], "eventsSha256": stream}
    return {"qlModel001Receipt": receipt, "decModelRoute001Summary": routing, "gate010Decision": walk}


if __name__ == "__main__":
    try:
        print(json.dumps(identity(Path.cwd()), sort_keys=True))
    except (OSError, ValueError) as error:
        raise SystemExit(f"Gate source refused: {error}") from None
