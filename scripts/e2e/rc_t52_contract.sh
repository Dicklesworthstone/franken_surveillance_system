#!/usr/bin/env bash
# RC-T52 — Bounded, noninteractive proof runner for RC-59 (cold-start compact hydration handles).
set -Eeuo pipefail

REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T52_LOG_DIR:-$ROOT/qualification-artifacts/rc-t52}"
mkdir -p "$OUT_DIR"
JSONL_LOG="$OUT_DIR/rc_t52_attempts.jsonl"

cd "$ROOT"
python3 -B scripts/schema_validate.py
python3 -B scripts/architecture_registry_consistency.py

LOG_FILE="$OUT_DIR/rc_t52_cargo.log"
T0="$(python3 -c 'import time; print(time.time_ns())')"
set +e
if command -v rch >/dev/null 2>&1; then
  rch exec -- cargo test --offline --locked -p fss-cli --test compact_envelope_tests --test rc_t73_compact_wire_contract > "$LOG_FILE" 2>&1
else
  cargo test --offline --locked -p fss-cli --test compact_envelope_tests --test rc_t73_compact_wire_contract > "$LOG_FILE" 2>&1
fi
RC=$?
set -e
T1="$(python3 -c 'import time; print(time.time_ns())')"
DUR_MS=$(( (T1 - T0) / 1000000 ))

# Explicit failure on zero assertions!
if ((RC == 0)) && ! grep -Eq "test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;" "$LOG_FILE"; then
  echo "[FAIL] RC-T52 zero or filtered assertions detected" >&2
  RC=2
fi

python3 - "$JSONL_LOG" "$LOG_FILE" "$REF" "$RC" "$DUR_MS" <<'PY'
import hashlib, json, os, pathlib, resource, subprocess, sys
log_p, out_p, ref, rc, ms = sys.argv[1:6]
data = pathlib.Path(out_p).read_bytes()
src = "git:" + subprocess.check_output(["git", "rev-parse", ref], text=True).strip()
rec = {
    "bead_id": "RC-T52",
    "source_digest": src,
    "anchor": ref,
    "case": "rc_t52_compact_hydration_handles",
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
echo "[rc_t52_contract] PASS (${DUR_MS}ms, log=${JSONL_LOG})"
