#!/usr/bin/env bash
# RC-25 / RC-T18 bounded, noninteractive supervisor observer routing, backpressure & revocation runner.
#
# Usage:
#   scripts/e2e/rc_t18_contract.sh [git-ref | --working-tree]
#
# Extracts a disposable Git archive of [git-ref] (default: HEAD) into a temporary directory
# (never using git worktrees), runs the ordinary production fss-daemon test suites offline under
# the locked nightly toolchain, validates per-stage JSONL logs (required cases, digests,
# generations, expected == observed dispositions, zero leaked obligations, zero secret canaries,
# zero payload bytes), and emits a JSONL summary to stdout (and optionally to
# FSS_RC_T18_RECEIPT_DIR). Set FSS_RC_T18_KEEP_STAGE=1 to retain the private stage
# with the full Cargo transcript and per-case logs for independent review.
#
# Local contract pass != owning qualification lane (QL-AGENT-001 / QL-SECURITY-001).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

GIT_REF="${1:-HEAD}"
if [[ "${GIT_REF}" == "--working-tree" ]]; then
  USE_WORKING_TREE=1
  SOURCE_COMMIT="$(git rev-parse --verify HEAD)"
  SOURCE_TREE="$(git rev-parse --verify "${SOURCE_COMMIT}^{tree}")"
  REPLAY_REF="--working-tree"
else
  USE_WORKING_TREE=0
  SOURCE_COMMIT="$(git rev-parse --verify --end-of-options "${GIT_REF}^{commit}")"
  SOURCE_TREE="$(git rev-parse --verify "${SOURCE_COMMIT}^{tree}")"
  REPLAY_REF="${SOURCE_COMMIT}"
fi

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export RCH_ENABLED=false
export FSS_RC_T18_SOURCE_COMMIT="${SOURCE_COMMIT}"
export FSS_RC_T18_SOURCE_TREE="${SOURCE_TREE}"
export FSS_RC_T18_REPLAY_CMD="scripts/e2e/rc_t18_contract.sh ${REPLAY_REF}"

TARGET_DIR="${FSS_E2E_TARGET_DIR:-${CARGO_TARGET_DIR:-/data/cargo-targets}}"
JOBS="${FSS_E2E_JOBS:-8}"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t18-XXXXXX")"
LOG_DIR="${STAGE_DIR}/logs"
mkdir -p "${LOG_DIR}"
export FSS_RC_T18_LOG_DIR="${LOG_DIR}"

cleanup() {
  if [[ -n "${STAGE_DIR:-}" && "${STAGE_DIR}" == *"/fss-rc-t18-"* && -d "${STAGE_DIR}" ]]; then
    python3 -B -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "${STAGE_DIR}"
  fi
}
if [[ "${FSS_RC_T18_KEEP_STAGE:-0}" == 1 ]]; then
  echo "rc_t18_contract: retaining ${STAGE_DIR}" >&2
else
  trap cleanup EXIT
fi

if [[ "${USE_WORKING_TREE}" -eq 1 ]]; then
  WORK_DIR="${REPO_ROOT}"
  SOURCE_MODE="working_tree"
else
  WORK_DIR="${STAGE_DIR}/archive"
  mkdir -p "${WORK_DIR}"
  git archive --format=tar "${SOURCE_COMMIT}" | tar -x -C "${WORK_DIR}"
  SOURCE_MODE="git_archive"
fi

TRANSCRIPT="${STAGE_DIR}/cargo_transcript.log"
START_NS="$(python3 -B -c 'import time; print(time.monotonic_ns())')"

set +e
(
  cd "${WORK_DIR}" || exit 1
  cargo test --locked --offline --message-format=json-render-diagnostics -j "${JOBS}" --target-dir "${TARGET_DIR}" \
    -p fss-daemon --test rc_t18_supervisor_observer_routing_contract -- --nocapture
) >"${TRANSCRIPT}" 2>&1
CARGO_RC=$?
set -e

END_NS="$(python3 -B -c 'import time; print(time.monotonic_ns())')"
ELAPSED_MS="$(( (END_NS - START_NS) / 1000000 ))"

if [[ "${CARGO_RC}" -ne 0 ]]; then
  echo "rc_t18_contract: cargo test exited with code ${CARGO_RC}" >&2
  grep -E '^(error(\[E[0-9]+\])?:|test .+ FAILED|Error:|failures:)' "${TRANSCRIPT}" | head -n 40 >&2 || true
  exit "${CARGO_RC}"
fi

RECEIPT_DIR="${FSS_RC_T18_RECEIPT_DIR:-}"
python3 -B - "${LOG_DIR}" "${TRANSCRIPT}" "${SOURCE_COMMIT}" "${SOURCE_TREE}" "${SOURCE_MODE}" "${ELAPSED_MS}" "${RECEIPT_DIR}" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import re
import sys

log_dir = pathlib.Path(sys.argv[1])
transcript_path = pathlib.Path(sys.argv[2])
source_commit = sys.argv[3]
source_tree = sys.argv[4]
source_mode = sys.argv[5]
elapsed_ms = int(sys.argv[6])
receipt_dir = pathlib.Path(sys.argv[7]) if sys.argv[7] else None

transcript_bytes = transcript_path.read_bytes()
transcript_text = transcript_bytes.decode("utf-8", errors="replace")
transcript_sha256 = hashlib.sha256(transcript_bytes).hexdigest()

FORBIDDEN_CANARIES = (
    "RC_T18_SECRET_CANARY_",
    "GEMINI_LIVE_KEY_CANARY_987654",
    "FSS_SECRET_CANARY",
    "ffd8ffe0",
    "ffd8ffdb",
    "/9j/4AAQ",
)

for canary in FORBIDDEN_CANARIES:
    if canary in transcript_text:
        raise SystemExit(f"rc_t18_contract: forbidden canary/payload leaked in transcript: {canary}")

if "test result: ok." not in transcript_text or "test result: FAILED" in transcript_text:
    raise SystemExit("rc_t18_contract: missing passing test result or detected FAILED test")

required_tests = {
    "continuity_frame_identity_survives_masking_and_reconnect",
    "continuity_http_snapshot_then_mode_drift_then_registered_stream",
    "test_01_refusals_before_positive_path_zero_unauthorized_bytes_and_no_stale_handles",
    "test_02_local_only_one_tick_reaches_one_session_and_preserves_base_ingest_and_detector",
    "test_03_loopback_mjpeg_stream_into_ordinary_daemon_reaches_tls13_receiver_with_source_digest_match",
    "test_04_two_camera_queue_isolation_and_preroll_plus_inflight_revocation_sink_fences",
}
passed = re.findall(r"^test (\w+) \.\.\. ok$", transcript_text, re.M)
passed_tests = len(passed)
results = re.findall(r"^test result: .+$", transcript_text, re.M)
if (sorted(passed) != sorted(required_tests) or len(results) != 1
        or not results[0].startswith(
            "test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;")):
    raise SystemExit("rc_t18_contract: missing, filtered or unexpected test")

executables = []
for line in transcript_text.splitlines():
    if not line.startswith("{"):
        continue
    msg = json.loads(line)
    if (msg.get("reason") == "compiler-artifact"
            and msg["target"]["name"] == "rc_t18_supervisor_observer_routing_contract"
            and msg["target"]["kind"] == ["test"] and msg["executable"]):
        executables.append(pathlib.Path(msg["executable"]))
if len(executables) != 1:
    raise SystemExit("rc_t18_contract: missing or ambiguous Cargo test executable")
with executables[0].open("rb") as test_binary:
    binary_sha256 = hashlib.file_digest(test_binary, "sha256").hexdigest()

def fixture(name):
    return "sha256:" + hashlib.sha256(f"rc-t18:{name}:v1".encode()).hexdigest()


refusals = fixture("refusal-matrix")
pair_fixture = "sha256:" + hashlib.sha256(b"rc-t18:two-camera-isolation:v4").hexdigest()
# The three JPEGs are encoded in the test. Pin the ordered fixture separately
# from the claimed success and the digest of the first received frame.
stream = "sha256:f07338f1049c21349da02bc4b2285d5a5988df7412ebd43d739923e384337666"
REQUIRED_CASES = {
    "refusal_disabled": (1, "disabled", refusals),
    "refusal_no_grant": (2, "no_grant", refusals),
    "refusal_revoked": (3, "revoked", refusals),
    "refusal_expired_lease": (4, "expired_lease", refusals),
    "refusal_missing_redaction_receipt": (5, "missing_redaction_receipt", refusals),
    "refusal_rotated_epoch": (6, "stale_mask_epoch", refusals),
    "refusal_held_or_schedule_closed": (7, "held_or_schedule_closed", refusals),
    "refusal_unpriced_or_budget_exhausted": (8, "unpriced_or_budget_exhausted", refusals),
    "refusal_slow_consumer": (9, "dropped_queue_full", refusals),
    "refusal_cancellation": (10, "disabled", refusals),
    "local_only_one_tick_and_base_preservation": (11, "admitted_local_session", fixture("local-only-parity")),
    "loopback_stream_source_digest_match": (12, "admitted_remote_queue", stream),
    "two_camera_queue_isolation": (13, "admitted_remote_queue", pair_fixture),
    "two_camera_slow": (13, "dropped_queue_full", pair_fixture),
    "two_camera_fast": (13, "admitted_remote_queue", pair_fixture),
    "preroll_revocation_sink_fence": (14, "admitted_remote_queue", fixture("preroll-revocation")),
    "inflight_revocation_sink_fence": (15, "admitted_remote_queue", fixture("inflight-revocation")),
    "inflight_revocation_cancelled": (16, "admitted_remote_queue", fixture("inflight-revocation:cancelled")),
}

REQUIRED_KEYS = {
    "case",
    "seed",
    "source_digest",
    "fixture_digest",
    "stream_generation",
    "mask_epoch",
    "memory_epoch",
    "expected_disposition",
    "observed_disposition",
    "wall_time_ms",
    "peak_bytes",
    "delivery_age_ns",
    "frames_dropped_queue",
    "frames_dropped_stale_mask",
    "leaked_obligations",
    "exit_identity",
    "replay_command",
}

jsonl_files = sorted(log_dir.glob("*.jsonl"))
if not jsonl_files:
    raise SystemExit("rc_t18_contract: no per-stage JSONL log files produced")

records = []
seen_cases = set()
for jf in jsonl_files:
    raw = jf.read_text(encoding="utf-8")
    for canary in FORBIDDEN_CANARIES:
        if canary in raw:
            raise SystemExit(f"rc_t18_contract: forbidden canary/payload in {jf.name}: {canary}")
    for line_no, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if rec.keys() != REQUIRED_KEYS:
            raise SystemExit(f"rc_t18_contract: invalid fields at {jf.name}:{line_no}")
        if rec["case"] not in REQUIRED_CASES or rec["case"] in seen_cases:
            raise SystemExit(f"rc_t18_contract: unexpected or duplicate case in {jf.name}:{line_no}")
        offset, expected, fixture_digest = REQUIRED_CASES[rec["case"]]
        if (rec["seed"] != 2_026_121_218 + offset or rec["fixture_digest"] != fixture_digest
                or rec["expected_disposition"] != expected
                or any(type(rec[k]) is not int or rec[k] <= 0 for k in (
                    "seed", "stream_generation", "mask_epoch", "memory_epoch"))
                or any(type(rec[k]) is not int or rec[k] < 0 for k in (
                    "wall_time_ms", "peak_bytes", "delivery_age_ns", "frames_dropped_queue",
                    "frames_dropped_stale_mask", "leaked_obligations"))):
            raise SystemExit(f"rc_t18_contract: unbound or mislabelled case at {jf.name}:{line_no}")
        if rec["exit_identity"] != "EXIT-OK-000" or rec["replay_command"] != os.environ["FSS_RC_T18_REPLAY_CMD"]:
            raise SystemExit(f"rc_t18_contract: invalid replay or exit identity for {rec['case']}")
        if rec["observed_disposition"] != expected:
            raise SystemExit(f"rc_t18_contract: disposition mismatch for {rec['case']}")
        if rec["leaked_obligations"] != 0:
            raise SystemExit(
                f"rc_t18_contract: case={rec['case']} leaked_obligations={rec['leaked_obligations']}"
            )
        if rec["case"] in {"inflight_revocation_sink_fence", "inflight_revocation_cancelled"}:
            if rec["frames_dropped_stale_mask"] != 2 or rec["frames_dropped_queue"] != 0:
                raise SystemExit(f"rc_t18_contract: case={rec['case']} expected two stale drops and no saturation")
        if rec["case"] == "two_camera_queue_isolation" and rec["frames_dropped_queue"] < 3:
            raise SystemExit("rc_t18_contract: missing slow camera saturation")
        for key in ("source_digest", "fixture_digest"):
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", rec[key]):
                raise SystemExit(f"rc_t18_contract: case={rec['case']} invalid {key}")
        seen_cases.add(rec["case"])
        records.append(rec)

missing_cases = sorted(REQUIRED_CASES.keys() - seen_cases)
if missing_cases:
    raise SystemExit(f"rc_t18_contract: missing required cases: {missing_cases}")

rows = {row["case"]: row for row in records}
if (rows["loopback_stream_source_digest_match"]["source_digest"]
        != "sha256:962cc9b28ca326d6478c7b43c34fe12b1028ae6233d2d0861aa64ec2a6c354f6"):
    raise SystemExit("rc_t18_contract: unexpected first loopback frame")
pair = rows["two_camera_queue_isolation"]
slow = rows["two_camera_slow"]
fast = rows["two_camera_fast"]
for camera, last_seq, disposition in (
    (slow, 7, "dropped_queue_full"),
    (fast, 3, "admitted_remote_queue"),
):
    # Both feeds carry generation 1, quiescent 32x32 frames. Check the final
    # trial for each camera independently of Rust's source digest helper.
    pixels = b"FSSA" + (1).to_bytes(8, "big") + last_seq.to_bytes(8, "big") + bytes([32]) * 1024
    if (camera["source_digest"] != "sha256:" + hashlib.sha256(pixels).hexdigest()
            or camera["observed_disposition"] != disposition
            or any(camera[k] != pair[k] for k in (
                "seed", "fixture_digest", "stream_generation", "mask_epoch", "memory_epoch"))
            or camera["peak_bytes"] <= 0 or camera["delivery_age_ns"] < 0
            or camera["frames_dropped_stale_mask"] != 0):
        raise SystemExit(f"rc_t18_contract: invalid camera observation for {camera['case']}")
if (slow["frames_dropped_queue"] != pair["frames_dropped_queue"]
        or fast["frames_dropped_queue"] != 0
        or pair["peak_bytes"] != max(slow["peak_bytes"], fast["peak_bytes"])
        or pair["delivery_age_ns"] != fast["delivery_age_ns"]):
    raise SystemExit("rc_t18_contract: per-camera pressure disagrees with the paired observation")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.30", "fss-rc-bridge-epic-tzu2o.31"],
    "case": "rc_t18_suite_summary",
    "qualification_claim": "local_contract_pass_not_owning_qualification_lane",
    "source_mode": source_mode,
    "source_commit": source_commit if source_mode == "git_archive" else None,
    "source_tree": source_tree if source_mode == "git_archive" else None,
    "checkout_base_commit": source_commit,
    "test_binary_sha256_after_run": f"sha256:{binary_sha256}",
    "tests_passed": passed_tests,
    "stages_verified": len(records),
    "required_cases_verified": len(REQUIRED_CASES),
    "transcript_sha256": f"sha256:{transcript_sha256}",
    "wall_time_ms": elapsed_ms,
    "leaked_obligations": 0,
    "expected_disposition": "pass",
    "observed_disposition": "pass",
    "exit_identity": "EXIT-OK-000",
    "replay_command": os.environ["FSS_RC_T18_REPLAY_CMD"],
}

for rec in records:
    print(json.dumps(rec, sort_keys=True))
print(json.dumps(summary, sort_keys=True))

if receipt_dir is not None:
    receipt_dir.mkdir(parents=True, exist_ok=True)
    jsonl_out = receipt_dir / f"rc_t18_{source_mode}.jsonl"
    summary_out = receipt_dir / f"rc_t18_{source_mode}_summary.json"
    with jsonl_out.open("x", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        f.write(json.dumps(summary, sort_keys=True) + "\n")
    with summary_out.open("x", encoding="utf-8") as f:
        print(json.dumps(summary, indent=2, sort_keys=True), file=f)
PYEOF
