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
# FSS_RC_T18_RECEIPT_DIR).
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
  SOURCE_COMMIT="$(git rev-parse --verify --end-of-options "${GIT_REF}^{}")"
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
trap cleanup EXIT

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
  cd "${WORK_DIR}"
  cargo test --locked --offline -j "${JOBS}" --target-dir "${TARGET_DIR}" \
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

passed_tests = sum(int(n) for n in re.findall(r"test result: ok\. (\d+) passed", transcript_text))
if passed_tests < 4:
    raise SystemExit(f"rc_t18_contract: expected at least 4 passing test functions, saw {passed_tests}")

REQUIRED_CASES = {
    "refusal_disabled",
    "refusal_no_grant",
    "refusal_revoked",
    "refusal_expired_lease",
    "refusal_missing_redaction_receipt",
    "refusal_rotated_epoch",
    "refusal_held_or_schedule_closed",
    "refusal_unpriced_or_budget_exhausted",
    "refusal_slow_consumer",
    "refusal_cancellation",
    "local_only_one_tick_and_base_preservation",
    "loopback_stream_source_digest_match",
    "two_camera_queue_isolation",
    "preroll_revocation_sink_fence",
    "inflight_revocation_sink_fence",
    "inflight_revocation_cancelled",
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
        missing = sorted(REQUIRED_KEYS - set(rec.keys()))
        if missing:
            raise SystemExit(f"rc_t18_contract: {jf.name}:{line_no} missing keys: {missing}")
        if rec["expected_disposition"] != rec["observed_disposition"]:
            raise SystemExit(
                f"rc_t18_contract: case={rec['case']} disposition mismatch: "
                f"expected={rec['expected_disposition']} observed={rec['observed_disposition']}"
            )
        if rec["leaked_obligations"] != 0:
            raise SystemExit(
                f"rc_t18_contract: case={rec['case']} leaked_obligations={rec['leaked_obligations']}"
            )
        if rec["case"] in {"inflight_revocation_sink_fence", "inflight_revocation_cancelled"}:
            if rec["frames_dropped_stale_mask"] != 2 or rec["frames_dropped_queue"] != 0:
                raise SystemExit(f"rc_t18_contract: case={rec['case']} expected two stale drops and no saturation")
        if not str(rec["source_digest"]).startswith("sha256:"):
            raise SystemExit(f"rc_t18_contract: case={rec['case']} invalid source_digest")
        if not str(rec["fixture_digest"]).startswith("sha256:"):
            raise SystemExit(f"rc_t18_contract: case={rec['case']} invalid fixture_digest")
        seen_cases.add(rec["case"])
        records.append(rec)

missing_cases = sorted(REQUIRED_CASES - seen_cases)
if missing_cases:
    raise SystemExit(f"rc_t18_contract: missing required cases: {missing_cases}")

summary = {
    "bead_ids": ["fss-rc-bridge-epic-tzu2o.30", "fss-rc-bridge-epic-tzu2o.31"],
    "case": "rc_t18_suite_summary",
    "qualification_claim": "local_contract_pass_not_owning_qualification_lane",
    "source_mode": source_mode,
    "source_commit": source_commit,
    "source_tree": source_tree,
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
    with jsonl_out.open("w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
        f.write(json.dumps(summary, sort_keys=True) + "\n")
    summary_out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYEOF
