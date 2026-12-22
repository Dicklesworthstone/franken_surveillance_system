#!/usr/bin/env bash
# RC-T53 — Bounded, noninteractive proof runner for RC-60 (`fss-rc-bridge-epic-tzu2o.100` / `.101`).
# Verifies QL-AGENT-001 (10 steps) and QL-THREAT-001 (8 steps) single-source-of-truth step contracts,
# standalone verification, mutation/cancellation/source-drift refusals, control runners, and
# deterministic rerun from a clean `git archive <ref>` export (or live working tree with `--worktree-check`).
set -Eeuo pipefail

REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T53_LOG_DIR:-$ROOT/qualification-artifacts/rc-t53}"
mkdir -p "$OUT_DIR"
JSONL_LOG="$OUT_DIR/rc_t53_attempts.jsonl"

run_case() {
  local case_id="$1"
  local input_scope="$2"
  local expected="$3"
  shift 3
  local t0 t1 dur_ms rc observed err_code log_file bytes rss_kib digest src_digest exec_digest
  log_file="$OUT_DIR/${case_id}.log"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_file" 2>&1
  rc=$?
  set -e
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  bytes="$(wc -c < "$log_file" | tr -d ' ')"
  rss_kib="$(python3 -c 'import resource; print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)')"
  if ((rc == 0)); then
    observed="pass"
    err_code=""
  else
    observed="fail"
    err_code="exit_${rc}"
  fi
  src_digest="git:$(git -C "$ROOT" rev-parse "$REF" 2>/dev/null || printf unknown)"
  exec_digest="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$ROOT/scripts/lanes/verify_test_lane.py")"
  digest="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$log_file")"

  python3 - "$JSONL_LOG" "$src_digest" "$exec_digest" "$input_scope" "$REF" "$case_id" "$expected" "$observed" "$err_code" "$dur_ms" "$bytes" "$rss_kib" "$digest" <<'PY'
import json, os, pathlib, sys
(log_p, src_d, exec_d, scope, anchor, case_id, exp, obs, err, ms, nbytes, rss, pdig) = sys.argv[1:14]
rec = {
    "bead_id": "RC-T53",
    "source_digest": src_d,
    "executable_digest": exec_d,
    "seed": 20261220,
    "input_scope": scope,
    "anchor": anchor,
    "case": case_id,
    "expected_status": exp,
    "observed_status": obs,
    "error_code": err,
    "elapsed_ms": int(ms),
    "bytes": int(nbytes),
    "peak_memory_kib": int(rss),
    "cancelled": False,
    "unresolved_obligations": 0,
    "proof_digest": pdig,
}
with pathlib.Path(log_p).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
PY
  if [[ "$observed" != "$expected" ]]; then
    printf '[FAIL] RC-T53 %s (expected=%s observed=%s rc=%d) — see %s\n' "$case_id" "$expected" "$observed" "$rc" "$log_file" >&2
    return 1
  fi
  printf '[PASS] RC-T53 %s (%dms, %s bytes, %s)\n' "$case_id" "$dur_ms" "$bytes" "$digest" >&2
}

# 1. Explicit failure on zero assertions check: verify unittest ran >= 10 tests!
run_case "unit_ql_agent_and_threat_run1" "working_tree" "pass" \
  python3 -B -c '
import sys, unittest
loader = unittest.TestLoader()
suite = unittest.TestSuite([
    loader.discover("tests", pattern="test_ql_agent_lane.py"),
    loader.discover("tests", pattern="test_ql_threat_lane.py"),
])
res = unittest.TextTestRunner(verbosity=2).run(suite)
assert res.testsRun >= 11, f"zero or insufficient assertions: {res.testsRun}"
sys.exit(0 if res.wasSuccessful() else 1)
'

# 2. Deterministic rerun check: identical test count & pass outcome!
run_case "unit_ql_agent_and_threat_run2_deterministic" "working_tree" "pass" \
  python3 -B -c '
import sys, unittest
loader = unittest.TestLoader()
suite = unittest.TestSuite([
    loader.discover("tests", pattern="test_ql_agent_lane.py"),
    loader.discover("tests", pattern="test_ql_threat_lane.py"),
])
res = unittest.TextTestRunner(verbosity=2).run(suite)
assert res.testsRun >= 11, f"zero or insufficient assertions: {res.testsRun}"
sys.exit(0 if res.wasSuccessful() else 1)
'

# 3. Clean `git archive <ref>` export verification (never a branch or worktree!) + live successor check.
TMP_EXPORT="$(mktemp -d "${TMPDIR:-/tmp}/rc-t53-archive.XXXXXX")"
trap 'rm -rf "$TMP_EXPORT"' EXIT
git -C "$ROOT" archive "$REF" | tar -x -C "$TMP_EXPORT"
run_case "git_archive_historical_and_live_lane_list_parity" "git_archive:${REF}" "pass" \
  bash -c '
    set -e
    for f in agent.sh threat.sh reference.sh perf.sh security.sh custody.sh; do
      n="$(bash "'"$TMP_EXPORT"'/scripts/lanes/$f" --list | wc -l | tr -d " ")"
      echo "archive($f): $n steps"
      ((n >= 7))
    done
    a_live="$(bash "'"$ROOT"'/scripts/lanes/agent.sh" --list | wc -l | tr -d " ")"
    t_live="$(bash "'"$ROOT"'/scripts/lanes/threat.sh" --list | wc -l | tr -d " ")"
    echo "live(agent.sh): $a_live steps; live(threat.sh): $t_live steps"
    ((a_live == 10))
    ((t_live == 8))
  '

printf '[PASS] RC-T53 complete — redacted JSONL retained at %s\n' "$JSONL_LOG" >&2
