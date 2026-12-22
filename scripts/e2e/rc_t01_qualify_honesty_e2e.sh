#!/usr/bin/env bash
# RC-T01 End-to-End Qualification Honesty, Manifest, Zero-Cargo & 6-Surface Suite.
# Verifies RC-03 + RC-18 with mandatory 14-field structured JSONL logging.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RUN_ID="${FSS_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
LOG_DIR="${FSS_TEST_LOG_DIR:-/tmp/fss-rc-t01-logs}"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/rc_t01_${RUN_ID}.jsonl"
export FSS_TEST_LOG_DIR="$LOG_DIR"

TARGET_DIR="${FSS_QUALIFY_TARGET_DIR:-/tmp/fss-qual-target}"
mkdir -p "$TARGET_DIR"

emit_step() {
  local step_id="$1"
  local outcome="$2"
  local latency_ms="$3"
  local err_code="$4"
  local detail="$5"
  local in_dig="$6"
  local out_dig="$7"
  python3 - "$LOG_FILE" "$RUN_ID" "$step_id" "$outcome" "$latency_ms" "$err_code" "$detail" "$in_dig" "$out_dig" <<'PY'
import json, sys, time
log_file, run_id, step_id, outcome, lat, err_code, detail, in_d, out_d = sys.argv[1:10]
rec = {
    "ts_ms": int(time.time() * 1000),
    "bead_id": "RC-T01",
    "test_name": "rc_t01_qualify_honesty_e2e",
    "step_id": step_id,
    "correlation_id": f"rc-t01:{run_id}:{step_id}",
    "plane": "authority",
    "seed": 20261212,
    "latency_ms": int(lat),
    "obligations_open": 0,
    "input_digest": in_d,
    "output_digest": out_d,
    "outcome": outcome,
    "error_code": err_code,
    "detail": detail,
}
with open(log_file, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

run_checked() {
  local step_id="$1"
  shift
  local t0 t1 dur out_file out_dig rc
  t0="$(python3 -c 'import time; print(int(time.time()*1000))')"
  out_file="$(mktemp)"
  set +e
  "$@" >"$out_file" 2>&1
  rc=$?
  set -e
  t1="$(python3 -c 'import time; print(int(time.time()*1000))')"
  dur=$((t1 - t0))
  out_dig="sha256:$(sha256sum "$out_file" | awk '{print $1}')"
  if (( rc != 0 )); then
    tail -n 40 "$out_file" >&2
    emit_step "$step_id" "fail" "$dur" "ERR-RC-T01-STEP-FAILED" "command failed (exit=$rc): $*" "sha256:0000000000000000000000000000000000000000000000000000000000000000" "$out_dig"
    rm -f "$out_file"
    exit "$rc"
  fi
  emit_step "$step_id" "pass" "$dur" "" "passed: $*" "sha256:0000000000000000000000000000000000000000000000000000000000000000" "$out_dig"
  rm -f "$out_file"
}

# Step 1: Manifest audit + negative/positive tests
run_checked "manifest_audit_and_tests" bash -c 'python3 scripts/manifest_audit.py && python3 -m unittest tests/test_manifest_audit.py'

# Step 2: Anti-zero-Cargo proof theater checker + negative test
run_checked "anti_zero_cargo_theater" bash -c 'python3 scripts/no_zero_cargo_theater_checker.py && python3 -m unittest tests/test_no_zero_cargo_theater.py'

# Step 3: Zero production unreachable!() + zero CLI placeholder digests
run_checked "zero_prod_unreachable_and_placeholders" python3 - <<'PY'
from pathlib import Path
import sys

hits = []
for p in sorted(Path("crates").glob("*/src/**/*.rs")):
    if "/tests" in p.as_posix() or p.name.endswith("_tests.rs") or p.name == "tests.rs":
        continue
    lines = p.read_text(encoding="utf-8").splitlines()
    in_cfg_test = False
    brace_depth = 0
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#[cfg(test)]"):
            in_cfg_test = True
            brace_depth = 0
        if in_cfg_test:
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0 and "{" in "".join(lines[max(0, idx-3):idx]):
                in_cfg_test = False
            continue
        if "unreachable!(" in line:
            hits.append(f"{p}:{idx}: {stripped}")
if hits:
    print("Found production unreachable!() hits:", file=sys.stderr)
    for h in hits:
        print("  " + h, file=sys.stderr)
    sys.exit(1)

for rel in ("crates/fss-cli/src/observer_cmd.rs", "crates/fss-cli/src/event_hydration_query_cmd.rs"):
    txt = Path(rel).read_text(encoding="utf-8")
    for bad in ("placeholder-v1", "extended-placeholder"):
        if bad in txt:
            print(f"Found placeholder token {bad!r} in {rel}", file=sys.stderr)
            sys.exit(1)
print("OK: 0 production unreachable!() and 0 CLI placeholder digests")
PY

# Step 4: Full check-policy (WITHOUT --skip-manifest!) + schema + dependency constitution + 6-surface honesty + website showcase
run_checked "full_policy_and_6_surface_honesty" bash -c 'python3 scripts/check-policy.py && python3 scripts/dependency_constitution_checker.py && python3 scripts/verify_website_showcase.py && python3 -m unittest tests/test_status_surface_honesty.py tests/test_qualify_lane_wiring.py tests/test_capacity_check.py'

# Step 5: Verify lane scripts have --locked and zero /tmp/fss-mac-target
run_checked "lane_scripts_locked_and_portable" python3 - <<'PY'
from pathlib import Path
import sys

for name in ("adapter.sh", "model.sh", "geometry.sh", "privacy.sh", "scale_benchmark.sh", "macos_parity.sh"):
    p = Path("scripts/lanes") / name
    txt = p.read_text(encoding="utf-8")
    if "/tmp/fss-mac-target" in txt:
        print(f"hardcoded /tmp/fss-mac-target still present in {p}", file=sys.stderr)
        sys.exit(1)
    for idx, line in enumerate(txt.splitlines(), 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if "cargo " in s and any(sub in s for sub in ("cargo test", "cargo build", "cargo check", "cargo clippy")):
            if "--locked" not in s:
                print(f"missing --locked in {p}:{idx}: {s}", file=sys.stderr)
                sys.exit(1)
print("OK: all 6 lane scripts enforce --locked and portable target dirs")
PY

# Step 6: Run qualify.sh --lane policy with explicit --target-dir and validate receipt + commands.jsonl
QUAL_RECEIPT_DIR="$(mktemp -d /tmp/fss-rc-t01-policy-receipt.XXXXXX)"
run_checked "qualify_policy_lane_retained_receipt" bash -c "bash scripts/qualify.sh --lane policy --target-dir '$TARGET_DIR' --receipt-dir '$QUAL_RECEIPT_DIR'"

run_checked "validate_policy_receipt_and_commands_jsonl" python3 - "$QUAL_RECEIPT_DIR" <<'PY'
import json, subprocess, sys
from pathlib import Path
rdir = Path(sys.argv[1])
rec = json.loads((rdir / "qualification-receipt.json").read_text(encoding="utf-8"))
assert rec["status"] == "passed", f"expected passed receipt, got {rec['status']}"
head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
assert rec["sourceCommit"] == f"git:{head}", f"HEAD mismatch: {rec['sourceCommit']} != git:{head}"
cmds = [json.loads(l) for l in (rdir / "commands.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
steps = {c["id"] for c in cmds}
for required in ("capacity-preflight", "policy", "manifest-audit", "no-zero-cargo-theater"):
    assert required in steps, f"missing step {required} in commands.jsonl (saw {sorted(steps)})"
print(f"OK: policy receipt passed on git:{head} with {len(cmds)} logged commands")
PY

# Step 7: Live Lean 4 formal check (QL-FORMAL-001) + honest TLA unavailability check
FORMAL_DIR="$(mktemp -d /tmp/fss-rc-t01-formal.XXXXXX)"
run_checked "ql_formal_live_lean4_and_honest_tla" python3 scripts/ql_formal_lane.py --receipt-dir "$FORMAL_DIR" --allow-tla-unavailable

# Step 8: Validate every 14-field JSONL record written in this run
python3 - "$LOG_FILE" <<'PY'
import json, sys
from pathlib import Path
req = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}
lines = [l for l in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if l.strip()]
assert len(lines) >= 7, f"expected >= 7 JSONL records, got {len(lines)}"
for i, l in enumerate(lines, 1):
    obj = json.loads(l)
    missing = req - set(obj.keys())
    assert not missing, f"record {i} missing keys {missing}"
    assert obj["outcome"] == "pass", f"record {i} failed: {obj}"
print(f"RC-T01 E2E PASS: {len(lines)}/ {len(lines)} 14-field JSONL records verified ({sys.argv[1]})")
PY

python3 -c 'import shutil, sys; [shutil.rmtree(p, ignore_errors=True) for p in sys.argv[1:]]' "$QUAL_RECEIPT_DIR" "$FORMAL_DIR"
