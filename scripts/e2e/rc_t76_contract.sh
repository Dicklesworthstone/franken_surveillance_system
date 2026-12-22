#!/usr/bin/env bash
# RC-T76 — Bounded, noninteractive proof runner for RC-83 (critical standing-alert admission under constraints).
set -Eeuo pipefail

REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T76_LOG_DIR:-$ROOT/qualification-artifacts/rc-t76}"
mkdir -p "$OUT_DIR"
JSONL_LOG="$OUT_DIR/rc_t76_attempts.jsonl"

cd "$ROOT"
LOG_FILE="$OUT_DIR/rc_t76_cargo.log"
T0="$(python3 -c 'import time; print(time.time_ns())')"
set +e
{
  if command -v rch >/dev/null 2>&1; then
    rch exec -- cargo test --offline --locked -p fss-daemon --lib supervisor_notifications::tests
    rch exec -- cargo test --offline --locked -p fss-daemon --test standing_alerts_disjoint_tests
  else
    cargo test --offline --locked -p fss-daemon --lib supervisor_notifications::tests
    cargo test --offline --locked -p fss-daemon --test standing_alerts_disjoint_tests
  fi
} > "$LOG_FILE" 2>&1
RC=$?
set -e
T1="$(python3 -c 'import time; print(time.time_ns())')"
DUR_MS=$(( (T1 - T0) / 1000000 ))

if ((RC == 0)) && ! grep -Eq "test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured;" "$LOG_FILE"; then
  echo "[FAIL] RC-T76 zero assertions detected" >&2
  RC=2
fi

python3 - "$JSONL_LOG" "$LOG_FILE" "$REF" "$RC" "$DUR_MS" <<'PY'
import hashlib, json, os, pathlib, resource, subprocess, sys
log_p, out_p, ref, rc, ms = sys.argv[1:6]
data = pathlib.Path(out_p).read_bytes()
src = "git:" + subprocess.check_output(["git", "rev-parse", ref], text=True).strip()
rec = {
    "bead_id": "RC-T76",
    "source_digest": src,
    "anchor": ref,
    "case": "rc_t76_standing_alert_admission",
    "expected_status": "pass",
    "observed_status": "pass" if int(rc) == 0 else "fail",
    "error_code": "" if int(rc) == 0 else f"exit_{rc}",
    "elapsed_ms": int(ms),
    "bytes": len(data),
    "peak_memory_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
    "cancelled": False,
    "unresolved_obligations": 0,
    "proof_digest": "sha256:" + hashlib.sha256(data).hexdigest(),
}
with pathlib.Path(log_p).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
PY

if ((RC != 0)); then
  cat "$LOG_FILE" >&2
  exit "$RC"
fi
echo "[rc_t76_contract] PASS (${DUR_MS}ms, log=${JSONL_LOG})"
