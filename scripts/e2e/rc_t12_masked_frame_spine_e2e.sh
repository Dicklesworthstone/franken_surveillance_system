#!/usr/bin/env bash
set -euo pipefail

# RC-T12 (`fss-rc-bridge-epic-tzu2o.22`) / RC-21 (`fss-rc-bridge-epic-tzu2o.9`):
# End-to-end verification of the zero-copy privacy-dominant Arc<MaskedFrameView> spine:
# 1. Compiler-enforced visibility & type-level bypass refusal (`masked_frame_view_compile_fail`).
# 2. Multi-consumer canary zero-leak matrix, 0-LSB equivalence, corrupt-policy fail-closed,
#    atomic mask_epoch fence, bounded ring saturation, and >=60% 4-consumer zero-copy savings
#    (`masked_frame_view_zero_leak`).
# 3. Full validation of emitted 14-field structured JSONL logs.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${FSS_TEST_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t12-e2e.XXXXXX")}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
export RCH_ENABLED=false

echo "[RC-T12 E2E] Running compile-time visibility proof (masked_frame_view_compile_fail)..."
cargo test --locked --offline -j 8 -p fss-daemon --test masked_frame_view_compile_fail -- --nocapture

echo "[RC-T12 E2E] Running zero-leak canary matrix, epoch fence, and 4-consumer zero-copy benchmark..."
cargo test --locked --offline -j 8 -p fss-daemon --test masked_frame_view_zero_leak -- --nocapture

echo "[RC-T12 E2E] Validating 14-field structured JSONL audit logs in $LOG_DIR..."
python3 - "$LOG_DIR" <<'PY'
import glob, json, sys

log_dir = sys.argv[1]
files = sorted(glob.glob(f"{log_dir}/rc_t12_*.jsonl"))
if not files:
    print(f"ERROR: no rc_t12_*.jsonl files produced in {log_dir}", file=sys.stderr)
    sys.exit(1)

required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}

total = 0
for path in files:
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            obj = json.loads(line)
            missing = required - set(obj.keys())
            if missing:
                print(f"ERROR: {path}:{lineno} missing fields: {sorted(missing)}", file=sys.stderr)
                sys.exit(1)
            if obj["outcome"] != "pass":
                print(f"ERROR: {path}:{lineno} non-pass outcome: {obj}", file=sys.stderr)
                sys.exit(1)
            total += 1
            print(f"  OK [{obj['test_name']}:{obj['step_id']}] {obj['detail']}")

if total < 8:
    print(f"ERROR: expected >= 8 JSONL verification records, got {total}", file=sys.stderr)
    sys.exit(1)

print(f"[RC-T12 E2E] PASS: {total} structured 14-field JSONL records verified across {len(files)} log files.")
PY
