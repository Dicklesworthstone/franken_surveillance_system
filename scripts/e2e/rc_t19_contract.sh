#!/usr/bin/env bash
# RC-26 / RC-T19 bounded noninteractive contract runner:
# Traces semantic observer outcomes, versioned migration/rollback, starvation-free
# priority-first draining, witnessed-case adjudication, duplicate/reordered/late beats,
# crash-between-receipt-and-publication recovery, privacy/deletion invalidation,
# lower-privilege principal redaction, and cross-transport (`fss` CLI + `fss-mcp`)
# anchored readback parity across daemon restart.
#
# Usage:
#   scripts/e2e/rc_t19_contract.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t19_contract.sh --working-tree
#
# Environment overrides:
#   FSS_RC_T19_OUT_DIR        Fresh output directory for retained JSONL + summary JSON
#   FSS_RC_T19_KEEP_STAGE     Set to 1 to retain the private archive and binaries
#   FSS_E2E_TARGET_DIR        Shared Cargo target directory for disposable archive builds
#   FSS_RC_T19_TIMEOUT_SECS   Hard wall timeout per cargo test invocation (default: 900)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="archive"
GIT_REF="HEAD"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      MODE="working-tree"
      shift
      ;;
    --out-dir)
      FSS_RC_T19_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,20p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T19_TIMEOUT_SECS:-900}"
OUT_DIR="${FSS_RC_T19_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/rc-t19}"
mkdir -p "${OUT_DIR}"
if [[ -z "${FSS_RC_T19_OUT_DIR:-}" ]]; then
  OUT_DIR="$(mktemp -d "${OUT_DIR}/run.XXXXXX")"
fi
OUT_DIR="$(cd "${OUT_DIR}" && pwd -P)"
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0

WORK_TMP=""
cleanup() {
  if [[ -n "${WORK_TMP}" && -d "${WORK_TMP}" ]]; then
    python3 - "${WORK_TMP}" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
if [[ "${FSS_RC_T19_KEEP_STAGE:-0}" != 1 ]]; then
  trap cleanup EXIT
fi

if [[ "${MODE}" == "archive" ]]; then
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t19-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse --verify --end-of-options "${GIT_REF}^{commit}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  RUN_PREFIX="rc_t19_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
  SOURCE_TREE="$(git -C "${REPO_ROOT}" rev-parse --verify "${RESOLVED_REF}^{tree}")"
  echo "rc_t19_contract: stage ${WORK_TMP}" >&2
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t19_working_tree"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  SOURCE_DIGEST="working-tree:${RESOLVED_REF}"
  SOURCE_TREE=""
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets/franken_surveillance_system}"
fi

JSONL_PATH="${OUT_DIR}/${RUN_PREFIX}_stages.jsonl"
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
LOG_PATH="${OUT_DIR}/${RUN_PREFIX}_run.log"
for path in "${JSONL_PATH}" "${SUMMARY_PATH}" "${LOG_PATH}"; do
  if [[ -e "${path}" || -L "${path}" ]]; then
    echo "rc_t19_contract: select a fresh --out-dir" >&2
    exit 2
  fi
done
( set -C; : > "${JSONL_PATH}"; : > "${LOG_PATH}" )

run_bounded_cargo() {
  local label="$1" code=0 start=$SECONDS
  shift
  printf '\nRC_T19_BEGIN %s\n' "${label}" | tee -a "${LOG_PATH}"
  (
    cd "${RUN_ROOT}" || exit 1
    RCH_ENABLED=false \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    FSS_RC_T19_JSONL="${JSONL_PATH}" \
    timeout "${TIMEOUT_SECS}" "$@" --locked --offline --message-format=json-render-diagnostics \
      -j "${FSS_E2E_JOBS:-8}" -- --show-output --test-threads=1
  ) >> "${LOG_PATH}" 2>&1 || code=$?
  # A failing projection must not prevent the independent rights and transport
  # checks from running. The verifier below requires four successful exits.
  printf '\nRC_T19_END %s %d %d\n' "${label}" "${code}" "$((SECONDS - start))" | tee -a "${LOG_PATH}"
}

# 1. Core versioned outcome ledger, v1/v2 migration & safe rollback, plane-lock & provenance invariants.
run_bounded_cargo fss_core \
  cargo test -p fss-core --lib rc26_observer_outcome_ledger_versioned_migration_rollback_and_invariants

# 2. Daemon observer_supervisor: starvation-free priority-first drain + witnessed-case adjudication.
run_bounded_cargo fss_daemon \
  cargo test -p fss-daemon --lib rc26_priority_first_drain_no_starvation_and_witnessed_case_adjudication

# 3. Daemon supervisor + fss-reference replay full fault & recovery matrix.
run_bounded_cargo rc_t19_daemon_observer_outcomes_contract \
  cargo test -p fss-daemon --test rc_t19_daemon_observer_outcomes_contract

# 4. Cross-process live `fss` CLI + `fss-mcp` stdio JSON-RPC parity & lower-privilege redaction.
run_bounded_cargo rc_t19_cli_mcp_observer_readback_contract \
  cargo test -p fss-cli --test rc_t19_cli_mcp_observer_readback_contract

# 5. Strictly validate JSONL completeness, matching expected/observed dispositions, zero leaked
#    obligations, zero secret canaries, zero raw JPEG/payload bytes, and emit retained summary JSON.
python3 -B - "${JSONL_PATH}" "${SUMMARY_PATH}" "${LOG_PATH}" "${MODE}" "${SOURCE_DIGEST}" "${SOURCE_TREE}" <<'PY'
import hashlib
import json
import re
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
log_path = Path(sys.argv[3])
mode = sys.argv[4]
source_digest = sys.argv[5]
source_tree = sys.argv[6] or None

daemon = "rc_t19_daemon_observer_outcomes_contract"
transport = "rc_t19_cli_mcp_observer_readback_contract"
required_tests = {
    "fss_core": {"semantic_observer::tests::rc26_observer_outcome_ledger_versioned_migration_rollback_and_invariants"},
    "fss_daemon": {"observer_supervisor::tests::rc26_priority_first_drain_no_starvation_and_witnessed_case_adjudication"},
    daemon: {
        "rc_t19_daemon_supervisor_faults_crash_recovery_invalidation_and_reference_replay",
        "rights::a_clock_rollback_cannot_renew_a_lease_for_delayed_output",
        "rights::an_inconsistent_receipt_cannot_borrow_a_watched_sensor",
        "rights::continuity_cold_mask_refuses_a_delayed_beat_without_revoking_the_current_watch",
        "rights::continuity_disconnect_preserves_custody_without_repopulating_reset_memory",
        "rights::continuity_first_mask_after_restart_withdraws_the_unmasked_prefix_immediately",
        "rights::continuity_provider_restart_reserves_memory_beyond_retained_resets",
        "rights::continuity_reconnect_does_not_renew_an_expired_watch",
        "rights::continuity_redeclaring_the_same_mask_preserves_current_detail",
        "rights::continuity_restart_repairs_a_mask_commit_missing_its_observer_marker",
        "rights::delayed_adjudication_cannot_acquire_the_new_camera_epoch",
        "rights::disconnected_lease_expiry_withdraws_detail_once_and_survives_restart",
        "rights::historical_source_withdrawal_does_not_hide_the_other_source",
        "rights::native_pack_deletion_clamps_prior_detail_and_a_torn_log_refuses_readback",
        "rights::native_pack_deletion_refuses_a_queued_beat_without_an_observer_marker",
        "rights::quiet_expiry_discards_local_frames_and_rollback_cannot_repopulate_them",
        "rights::reboot_after_expiry_withdraws_before_the_first_tick",
        "rights::removed_watch_refuses_delayed_output_and_redacts_prior_detail_on_reopen",
    },
    transport: {"rc_t19_cli_and_mcp_cross_transport_anchored_readback_gaps_and_lower_privilege"},
}
required_cases = {
    "refusal_before_positive_path": "refused_fail_closed",
    "positive_beat_zero_effect_authority": "anchored_derived_zero_effects",
    "duplicate_and_reordered_beats": "dedup_and_reorder_rejected",
    "witnessed_case_adjudication_prov006": "adjudication_anchored_prov006_zero_effects",
    "budget_exhaustion_reset_and_late_beat": "terminal_preserved_late_rejected",
    "crash_between_receipt_and_publication": "crash_gap_reconciled_across_restart",
    "lower_privilege_principal_redaction": "redacted_with_identical_anchor",
    "privacy_revocation_deletion_and_follow_replay": "invalidated_redacted_non_silent_follow",
    "priority_saturation_and_lease_expiry": "priority_gap_and_lease_expiry_enforced",
    "cli_mcp_authorized_query_follow_parity": "identical_anchors_gaps_zero_effects",
    "cli_mcp_lower_privilege_redaction": "redacted_both_transports_same_anchor",
    "late_beat_cannot_reverse_terminal_or_discharge_obligation": "terminal_and_obligation_intact",
}
required_keys = {
    "case",
    "seed",
    "source_digest",
    "fixture_digest",
    "generations",
    "expected_disposition",
    "observed_disposition",
    "wall_time_ms",
    "peak_bytes",
    "leaked_obligations",
    "exit_identity",
    "replay_command",
}

def motion(generation, sequence, luma, memory=1, mask=1):
    # Rebuild the synthetic input independently of the Rust receipt. Include
    # the complete raster and the two big-endian counters in the FSSA header.
    header = b"FSSA" + generation.to_bytes(8, "big") + sequence.to_bytes(8, "big")
    pixels = bytes(luma if 12 <= x < 24 and 12 <= y < 24 else 32
                   for y in range(32) for x in range(32))
    return ("motion_frame", header + pixels, generation, memory, mask)

# This fixture reopens the daemon after sequence 12 and the CLI site after
# sequence 9. Reset cases name the injected epoch and the last admitted input.
# An adjudication binds its own case witness, independently of any image.
inputs = {
    "refusal_before_positive_path": motion(1, 2, 140),
    "positive_beat_zero_effect_authority": motion(1, 2, 140),
    "duplicate_and_reordered_beats": motion(1, 3, 140),
    "witnessed_case_adjudication_prov006": ("case_witness", b"case-witness-rc-t19-1", 1, 1, 1),
    "budget_exhaustion_reset_and_late_beat": motion(1, 3, 140, memory=2, mask=2),
    "crash_between_receipt_and_publication": motion(1, 3, 140, memory=3),
    "lower_privilege_principal_redaction": motion(13, 1, 174, memory=4),
    "privacy_revocation_deletion_and_follow_replay": motion(13, 1, 174, memory=4),
    "priority_saturation_and_lease_expiry": ("case_witness", b"priority-sat-case-witness", 1, 1, 1),
    "cli_mcp_authorized_query_follow_parity": motion(10, 1, 175, memory=3),
    "cli_mcp_lower_privilege_redaction": motion(10, 1, 175, memory=3),
    "late_beat_cannot_reverse_terminal_or_discharge_obligation": motion(1, 2, 150),
}
if inputs.keys() != required_cases.keys():
    raise SystemExit("FAIL: unbound case definition")

def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise SystemExit("FAIL: duplicate JSON field")
    return fields

forbidden_canaries = [
    "RC_T19_SECRET_CANARY_NEVER_LEAK_4419",
    "RC_T19_CLI_MCP_SECRET_CANARY_8831",
    "WITHHELD_PRIVATE_OBSERVER_DETAIL_9921",
    "WITHHELD_CLI_MCP_BEAT_DETAIL_5512",
    "\xff\xd8\xff",
    "/9j/4AAQ",
]

raw_jsonl = jsonl_path.read_text(encoding="utf-8")
raw_log = log_path.read_text(encoding="utf-8")
for canary in forbidden_canaries:
    if canary in raw_jsonl:
        raise SystemExit("FAIL: canary or payload in JSONL")
    if canary in raw_log:
        raise SystemExit("FAIL: canary or payload in Cargo transcript")

def digest(path):
    with path.open("rb") as f:
        return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest()

targets = {}
programs = {}
failures = []
blocks = re.findall(r"^RC_T19_BEGIN (\w+)\n(.*?)^RC_T19_END \1 (\d+) (\d+)$", raw_log, re.M | re.S)
if ([label for label, *_ in blocks] != list(required_tests)
        or raw_log.count("RC_T19_BEGIN ") != len(blocks)
        or raw_log.count("RC_T19_END ") != len(blocks)):
    raise SystemExit("FAIL: missing or duplicated Cargo target")
for label, block, code, elapsed in blocks:
    passed = re.findall(r"^test ([\w:]+) \.\.\. ok$", block, re.M)
    summaries = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", block, re.M)
    good = (code == "0" and sorted(passed) == sorted(required_tests[label])
            and summaries == [str(len(passed))] and "test result: FAILED" not in block)
    files = {}
    wanted = {label, "fss", "fss-mcp"} if label == transport else {label}
    for line in block.splitlines():
        if not line.startswith('{"reason":'):
            continue
        doc = json.loads(line)
        if doc.get("reason") != "compiler-artifact" or not doc.get("executable"):
            continue
        name = doc["target"]["name"]
        if name in wanted:
            if name in files or doc["profile"]["test"] != (name == label):
                raise SystemExit("FAIL: ambiguous Cargo executable")
            files[name] = digest(Path(doc["executable"]))
    programs.update(files)
    if not good or files.keys() != wanted:
        failures.append(label)
    targets[label] = dict(exit=int(code), elapsed_seconds=int(elapsed), passed=passed)

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.32", "fss-rc-bridge-epic-tzu2o.33",
                 "fss-rc-bridge-epic-tzu2o.245"],
    "mode": mode,
    "source_digest": source_digest,
    "source_tree": source_tree,
    "replay": "scripts/e2e/rc_t19_contract.sh " + (
        source_digest.removeprefix("git:") if source_tree else "--working-tree"),
    "qualification_scope": "local_contract_only",
    "seed": 19019,
    "jsonl_path": str(jsonl_path),
    "jsonl_sha256": digest(jsonl_path),
    "cargo_transcript_sha256": digest(log_path),
    "executable_sha256_after_run": programs,
    "targets": targets,
    "status": "FAIL",
}
if failures:
    summary["failed_targets"] = failures
    with summary_path.open("x", encoding="utf-8") as f:
        print(json.dumps(summary, indent=2), file=f)
    raise SystemExit("FAIL: Cargo result or executable inventory for " + ", ".join(failures))

# Link both principals to one anchor before the obligation and a second one
# shared by the Pulse refusal and its priced Brief recovery.
reads = []
anchors = {}
read_block = next(block for label, block, *_ in blocks if label == transport)
for line in read_block.splitlines():
    if not line.startswith("RC_T19_READ "):
        continue
    match = re.fullmatch(
        r"RC_T19_READ (principal:local-operator|principal:viewer-readonly) (pulse|brief) "
        r"(true|false) (true|false) ([0-9]+) (sha256:[0-9a-f]{64}) "
        r"([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)", line)
    if not match:
        raise SystemExit("FAIL: invalid context observation")
    principal, view, duty, refused, seq, root, tokens, size, ops, cli, mcp = match.groups()
    duty, refused = duty == "true", refused == "true"
    seq, tokens, size, ops, cli, mcp = map(int, (seq, tokens, size, ops, cli, mcp))
    if (anchors.setdefault(duty, (seq, root)) != (seq, root)
            or min(seq, size, ops, cli, mcp) <= 0
            or not (tokens == 0 if refused else 0 < tokens <= (300 if view == "pulse" else 1600))):
        raise SystemExit("FAIL: inconsistent anchor or context costs")
    reads.append(dict(principal=principal, view=view, pending=duty, refused=refused,
                      sequence=seq, authority_root=root, tokens=tokens, read_bytes=size,
                      storage_operations=ops, cli_bytes=cli, mcp_content_bytes=mcp))
expected_reads = [(p, view, duty, refused) for p in ("principal:local-operator", "principal:viewer-readonly")
                  for view, duty, refused in (("pulse", False, False), ("pulse", True, True),
                                              ("brief", True, False))]
if (raw_log.count("RC_T19_READ ") != len(expected_reads)
        or sorted((r["principal"], r["view"], r["pending"], r["refused"]) for r in reads)
        != sorted(expected_reads) or anchors[True][0] <= anchors[False][0]
        or anchors[True][1] == anchors[False][1]):
    raise SystemExit("FAIL: context read inventory")

# The two query/follow clients must agree with an independent reopening.
# The final viewer query follows the attempted late beat.
pairs = {}
for line in read_block.splitlines():
    if not line.startswith("RC_T19_PAIR "):
        continue
    match = re.fullmatch(
        r"RC_T19_PAIR (principal:local-operator|principal:viewer-readonly) "
        r"(query|follow_brief|follow_pulse|late_query) ([0-9]+) "
        r"(sha256:[0-9a-f]{64}) ([0-9]+) ([0-9]+)", line)
    if not match:
        raise SystemExit("FAIL: invalid query or follow record")
    principal, operation, seq, root, cli, mcp = match.groups()
    if (anchors[operation == "late_query"] != (int(seq), root)
            or (principal, operation) in pairs or min(int(cli), int(mcp)) <= 0):
        raise SystemExit("FAIL: query or follow at an unexpected anchor or price")
    pairs[principal, operation] = dict(principal=principal, operation=operation,
                                       sequence=int(seq), authority_root=root,
                                       cli_bytes=int(cli), mcp_content_bytes=int(mcp))
expected_pairs = {(p, op) for p in ("principal:local-operator", "principal:viewer-readonly")
                  for op in ("query", "follow_brief", "follow_pulse")}
expected_pairs.add(("principal:viewer-readonly", "late_query"))
if pairs.keys() != expected_pairs or raw_log.count("RC_T19_PAIR ") != len(expected_pairs):
    raise SystemExit("FAIL: query and follow inventory")
queries = {
    "cli_mcp_authorized_query_follow_parity": pairs["principal:local-operator", "query"],
    "cli_mcp_lower_privilege_redaction": pairs["principal:viewer-readonly", "query"],
    "late_beat_cannot_reverse_terminal_or_discharge_obligation": pairs["principal:viewer-readonly", "late_query"],
}

rows = []
seen_cases = set()
for lineno, line in enumerate(raw_jsonl.splitlines(), start=1):
    row = json.loads(line, object_pairs_hook=unique_fields)
    if (not isinstance(row, dict) or row.keys() != required_keys
            or not isinstance(row["case"], str)):
        raise SystemExit(f"FAIL: unexpected JSONL fields on line {lineno}")
    case = row["case"]
    if (case not in required_cases or case in seen_cases
            or type(row["seed"]) is not int or row["seed"] != 19019
            or row["expected_disposition"] != required_cases[case]):
        raise SystemExit(f"FAIL: unexpected, repeated or relabelled stage on line {lineno}")
    is_cli = case in queries
    if is_cli and row["peak_bytes"] != max(queries[case]["cli_bytes"], queries[case]["mcp_content_bytes"]):
        raise SystemExit(f"FAIL: query reply bytes on line {lineno}")
    owner = "cli" if is_cli else "daemon"
    test = transport if is_cli else daemon
    fixture = f"rc-t19-{'cli-mcp' if is_cli else 'daemon'}-fixture-v1"
    _, source, generation, memory, mask = inputs[case]
    if (row["replay_command"] != f"RCH_ENABLED=false cargo test -p fss-{owner} --test {test} --locked --offline"
            or row["source_digest"] != "sha256:" + hashlib.sha256(source).hexdigest()
            or row["fixture_digest"] != "sha256:" + hashlib.sha256(fixture.encode()).hexdigest()
            or row["generations"] != dict(stream_generation=generation, memory_epoch=memory, mask_epoch=mask)
            or any(type(n) is not int for n in row["generations"].values())
            or type(row["wall_time_ms"]) is not int or row["wall_time_ms"] < 0
            or type(row["peak_bytes"]) is not int or row["peak_bytes"] <= 0):
        raise SystemExit(f"FAIL: unbound or unmeasured stage on line {lineno}")
    if row["expected_disposition"] != row["observed_disposition"]:
        raise SystemExit(f"FAIL: disposition mismatch on line {lineno}")
    if type(row["leaked_obligations"]) is not int or row["leaked_obligations"] != 0:
        raise SystemExit(f"FAIL: obligation accounting on line {lineno}")
    if row["exit_identity"] != "OK":
        raise SystemExit(f"FAIL: exit identity on line {lineno}")
    seen_cases.add(row["case"])
    rows.append(row)

missing = [c for c in required_cases if c not in seen_cases]
if missing:
    raise SystemExit(f"FAIL: truncated or incomplete RC-T19 run; missing cases: {missing}")

summary.update({
    "qualification_scope": "local_contract_pass_not_owning_qualification_lane",
    "context_reads": reads,
    "query_and_follow": list(pairs.values()),
    "source_kind": {case: spec[0] for case, spec in inputs.items()},
    "peak_bytes_scope": {
        row["case"]: ("larger of the two query replies" if row["case"] in queries
                      else "encoded outcome ledger" if row["case"] in {
                          "refusal_before_positive_path", "duplicate_and_reordered_beats",
                          "witnessed_case_adjudication_prov006", "budget_exhaustion_reset_and_late_beat"
                      } else "snapshot bytes read") for row in rows
    },
    "cases_verified": len(rows),
    "required_cases_verified": len(required_cases),
    "leaked_obligations_total": sum(r["leaked_obligations"] for r in rows),
    "secret_canaries_detected": 0,
    "status": "PASS",
})
with summary_path.open("x", encoding="utf-8") as f:
    print(json.dumps(summary, indent=2), file=f)
print(json.dumps(summary, indent=2))
PY
