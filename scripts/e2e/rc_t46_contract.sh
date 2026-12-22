#!/usr/bin/env bash
# RC-T46 — Independent bounded, noninteractive proof runner & standalone verifier for RC-53
# (`fss-rc-bridge-epic-tzu2o.86` / `.87`: reconcile completed bridge work against one immutable
# source tree without relying on a producer checkout).
#
# Usage:
#   scripts/e2e/rc_t46_contract.sh [git-ref] [--out-dir DIR]
#   scripts/e2e/rc_t46_contract.sh --verify <out-dir>
#
# Environment overrides:
#   FSS_RC_T46_OUT_DIR        Fresh output directory for retained redacted JSONL + inventory
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERIFY_DIR=""
GIT_REF="HEAD"
OUT_DIR_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify)
      VERIFY_DIR="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR_ARG="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,12p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

verify_bundle() {
  local dir="$1"
  python3 -B - "$dir" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

out_dir = pathlib.Path(sys.argv[1])
jsonl_path = out_dir / "rc_t46_attempts.jsonl"
if not jsonl_path.is_file():
    sys.exit(f"ERR-RC-T46-MISSING-LOG: missing {jsonl_path}")

required_cases = {
    "reconciliation_unit_and_selector_tests": "pass",
    "immutable_export_inventory_run1": "pass",
    "immutable_export_inventory_run2_deterministic": "pass",
    "rc_t36_runner_drift_and_reuse_refusal": "pass",
    "clean_export_manifest_and_policy": "pass",
}
required_fields = (
    "bead_id",
    "source_digest",
    "executable_digest",
    "seed",
    "input_scope",
    "anchor",
    "case",
    "expected_status",
    "observed_status",
    "error_code",
    "elapsed_ms",
    "bytes",
    "peak_memory_kib",
    "cancelled",
    "unresolved_obligations",
    "proof_digest",
)
secret_patterns = (
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"(?i)authorization:\s*bearer\s+\S+"),
    re.compile(r"rtsp://[^/\s:@]+:[^/\s@]+@"),
)

rows = []
for lineno, raw in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
    if not raw.strip():
        continue
    try:
        rec = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.exit(f"ERR-RC-T46-BAD-JSON: line {lineno}: {exc}")
    for key in required_fields:
        if key not in rec:
            sys.exit(f"ERR-RC-T46-MISSING-FIELD: line {lineno} missing {key}")
    if rec["bead_id"] != "RC-T46":
        sys.exit(f"ERR-RC-T46-BAD-BEAD: line {lineno} bead_id={rec['bead_id']!r}")
    if rec["cancelled"] is not False or rec["unresolved_obligations"] != 0:
        sys.exit(f"ERR-RC-T46-UNRESOLVED: line {lineno} case={rec['case']}")
    log_path = out_dir / f"{rec['case']}.log"
    if not log_path.is_file():
        sys.exit(f"ERR-RC-T46-MISSING-CASE-LOG: {log_path}")
    log_bytes = log_path.read_bytes()
    actual_digest = "sha256:" + hashlib.sha256(log_bytes).hexdigest()
    if actual_digest != rec["proof_digest"]:
        sys.exit(
            f"ERR-RC-T46-DIGEST-MISMATCH: {rec['case']} expected {rec['proof_digest']} got {actual_digest}"
        )
    if len(log_bytes) != rec["bytes"]:
        sys.exit(
            f"ERR-RC-T46-BYTES-MISMATCH: {rec['case']} expected {rec['bytes']} got {len(log_bytes)}"
        )
    text = log_bytes.decode("utf-8", errors="replace")
    for pat in secret_patterns:
        if pat.search(text):
            sys.exit(f"ERR-RC-T46-SECRET-LEAK: {rec['case']} matched {pat.pattern}")
    rows.append(rec)

seen = {}
for rec in rows:
    if rec["case"] in seen:
        sys.exit(f"ERR-RC-T46-DUPLICATE-CASE: {rec['case']}")
    seen[rec["case"]] = rec

for case, expected in required_cases.items():
    if case not in seen:
        sys.exit(f"ERR-RC-T46-MISSING-CASE: {case}")
    rec = seen[case]
    if rec["expected_status"] != expected or rec["observed_status"] != expected:
        sys.exit(
            f"ERR-RC-T46-STATUS-MISMATCH: {case} expected={expected} "
            f"recorded_expected={rec['expected_status']} observed={rec['observed_status']}"
        )

inv1 = out_dir / "inventory_run1" / "inventory.json"
inv2 = out_dir / "inventory_run2" / "inventory.json"
if not inv1.is_file() or not inv2.is_file():
    sys.exit("ERR-RC-T46-MISSING-INVENTORY: inventory_run1 or inventory_run2 missing")
d1 = hashlib.sha256(inv1.read_bytes()).hexdigest()
d2 = hashlib.sha256(inv2.read_bytes()).hexdigest()
if d1 != d2:
    sys.exit(f"ERR-RC-T46-NONDETERMINISTIC-INVENTORY: {d1} != {d2}")

doc = json.loads(inv1.read_text(encoding="utf-8"))
if doc.get("credited") != 0:
    sys.exit(f"ERR-RC-T46-AUTO-CREDITED: credited={doc.get('credited')}")
if doc.get("trackerDrift"):
    sys.exit(f"ERR-RC-T46-TRACKER-DRIFT: {len(doc['trackerDrift'])} drifted rows")
stale_or_diff = [
    path
    for path, meta in doc.get("artifacts", {}).items()
    if meta.get("state") in ("stale", "different", "unsafe")
]
if stale_or_diff:
    sys.exit(f"ERR-RC-T46-STALE-ARTIFACTS: {stale_or_diff[:10]}")

print(
    f"RC-T46 verifier PASSED: {len(required_cases)} required cases verified, "
    f"deterministic inventory sha256:{d1[:16]}..., 0 tracker drift, 0 stale/unsafe artifacts"
)
PY
}

if [[ -n "$VERIFY_DIR" ]]; then
  verify_bundle "$VERIFY_DIR"
  exit 0
fi

if [[ -n "$OUT_DIR_ARG" ]]; then
  OUT_DIR="$OUT_DIR_ARG"
elif [[ -n "${FSS_RC_T46_OUT_DIR:-}" ]]; then
  OUT_DIR="$FSS_RC_T46_OUT_DIR"
else
  base="$REPO_ROOT/qualification-artifacts/rc-t46"
  mkdir -p "$base"
  OUT_DIR="$(mktemp -d "$base/run.XXXXXXXX")"
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
JSONL_LOG="$OUT_DIR/rc_t46_attempts.jsonl"

# Claim result slot atomically; never overwrite or append into a reused output directory.
python3 -B - "$JSONL_LOG" <<'PY'
import os
import sys
if os.path.lexists(sys.argv[1]):
    sys.exit(f"ERR-RC-T46-REUSED-OUTPUT: {sys.argv[1]} already exists")
with open(sys.argv[1], "x", encoding="utf-8"):
    pass
PY

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rc-t46-export.XXXXXX")"
cleanup() {
  if [[ -n "${WORK_TMP:-}" && -d "${WORK_TMP}" ]]; then
    python3 -B - "$WORK_TMP" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
trap cleanup EXIT

EXPORT_DIR="$WORK_TMP/export"
EMPTY_TARGET="$WORK_TMP/target"
FIXTURE_OUT="$WORK_TMP/fixture-output"
mkdir -p "$EXPORT_DIR" "$EMPTY_TARGET" "$FIXTURE_OUT"

RESOLVED_COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${GIT_REF}^{commit}")"
RESOLVED_TREE="$(git -C "$REPO_ROOT" rev-parse --verify "${RESOLVED_COMMIT}^{tree}")"
git -C "$REPO_ROOT" --no-replace-objects archive "$RESOLVED_COMMIT" | tar -x -C "$EXPORT_DIR"

SCRIPT_SHA="sha256:$(python3 -B - "$0" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"

run_case() {
  local case_id="$1"
  local input_scope="$2"
  local expected="$3"
  shift 3
  local log_file="$OUT_DIR/${case_id}.log"
  local t0 t1 dur_ms rc observed err_code bytes rss_kib pdig
  t0="$(python3 -B -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_file" 2>&1
  rc=$?
  set -e
  t1="$(python3 -B -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  bytes="$(wc -c < "$log_file" | tr -d ' ')"
  rss_kib="$(python3 -B -c 'import resource; print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)')"
  if ((rc == 0)); then
    observed="pass"
    err_code=""
  else
    observed="fail"
    err_code="exit_${rc}"
  fi
  pdig="sha256:$(python3 -B - "$log_file" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"

  python3 -B - "$JSONL_LOG" "git:${RESOLVED_COMMIT}" "$SCRIPT_SHA" "$input_scope" "git-tree:${RESOLVED_TREE}" "$case_id" "$expected" "$observed" "$err_code" "$dur_ms" "$bytes" "$rss_kib" "$pdig" <<'PY'
import json, os, pathlib, sys
(log_p, src_d, exec_d, scope, anchor, case_id, exp, obs, err, ms, nbytes, rss, pdig) = sys.argv[1:14]
rec = {
    "bead_id": "RC-T46",
    "source_digest": src_d,
    "executable_digest": exec_d,
    "seed": 20261221,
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
    fh.flush()
    os.fsync(fh.fileno())
PY
  if [[ "$observed" != "$expected" ]]; then
    printf '[FAIL] RC-T46 %s (expected=%s observed=%s rc=%d) — see %s\n' "$case_id" "$expected" "$observed" "$rc" "$log_file" >&2
    return 1
  fi
  printf '[PASS] RC-T46 %s (%dms, %s bytes, %s)\n' "$case_id" "$dur_ms" "$bytes" "$pdig" >&2
}

# Case 1: Adversarial unit, selector & runner-guard test suites (explicit non-zero assertion count >= 27).
run_case "reconciliation_unit_and_selector_tests" "git_archive:${RESOLVED_COMMIT}:unit_tests" "pass" \
  python3 -B - "$EXPORT_DIR" <<'PY'
import sys, unittest
sys.path.insert(0, sys.argv[1])
loader = unittest.TestLoader()
suite = unittest.TestSuite([
    loader.discover(f"{sys.argv[1]}/tests", pattern="test_rc53_bridge_reconciliation.py"),
    loader.discover(f"{sys.argv[1]}/tests", pattern="test_cargo_selection.py"),
    loader.discover(f"{sys.argv[1]}/tests", pattern="test_rc_runner_guard.py"),
])
res = unittest.TextTestRunner(verbosity=2).run(suite)
assert res.testsRun >= 27, f"zero or insufficient assertions: {res.testsRun}"
sys.exit(0 if res.wasSuccessful() else 1)
PY

# Case 2: Independent immutable-export reconciliation inventory run #1 (with empty target/fixture dirs).
run_case "immutable_export_inventory_run1" "git_archive:${RESOLVED_COMMIT}:inventory_1" "pass" \
  python3 -B "$REPO_ROOT/scripts/rc53_bridge_reconciliation.py" \
    --commit "$RESOLVED_COMMIT" --export "$EXPORT_DIR" --output "$OUT_DIR/inventory_run1"

# Case 3: Deterministic second inventory pass (must produce byte-identical inventory.json!).
run_case "immutable_export_inventory_run2_deterministic" "git_archive:${RESOLVED_COMMIT}:inventory_2" "pass" \
  python3 -B "$REPO_ROOT/scripts/rc53_bridge_reconciliation.py" \
    --commit "$RESOLVED_COMMIT" --export "$EXPORT_DIR" --output "$OUT_DIR/inventory_run2"

# Case 4: Historical ref runner-drift refusal (ERR-RC53-RUNNER-DRIFT) + reused-slot refusal (ERR-RC53-REUSED-OUTPUT).
run_case "rc_t36_runner_drift_and_reuse_refusal" "historical_ref:5381deb43" "pass" \
  python3 -B - "$REPO_ROOT" "$FIXTURE_OUT" <<'PY'
import pathlib, subprocess, sys

repo = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
slot = out / "drift_slot"
slot.mkdir(parents=True, exist_ok=True)
hist = "5381deb431cebccac791bd468c077c1383160330"

# 1. Historical commit lacks rc_t36_contract.sh -> must refuse with ERR-RC53-RUNNER-DRIFT.
r1 = subprocess.run(
    ["bash", "scripts/e2e/rc_t36_contract.sh", hist, "--out-dir", str(slot)],
    cwd=repo, capture_output=True, text=True, timeout=60,
)
assert r1.returncode != 0, "expected historical runner drift to fail closed"
combined1 = r1.stdout + "\n" + r1.stderr
assert "ERR-RC53-RUNNER-DRIFT" in combined1, f"missing ERR-RC53-RUNNER-DRIFT: {combined1}"
print("historical_runner_drift_refused_ok")

# 2. Reusing the exact same output slot -> must refuse with ERR-RC53-REUSED-OUTPUT before replay.
r2 = subprocess.run(
    ["bash", "scripts/e2e/rc_t36_contract.sh", hist, "--out-dir", str(slot)],
    cwd=repo, capture_output=True, text=True, timeout=30,
)
assert r2.returncode != 0, "expected reused output slot to fail closed"
combined2 = r2.stdout + "\n" + r2.stderr
assert "ERR-RC53-REUSED-OUTPUT" in combined2, f"missing ERR-RC53-REUSED-OUTPUT: {combined2}"
print("reused_output_slot_refused_ok")

# 3. Historical commit predating rc_t65_contract.sh -> must refuse BEFORE running tests.
r3 = subprocess.run(
    ["bash", "scripts/e2e/rc_t65_contract.sh", "3c6e6719027f42612f8b1cc9eebbf7e2a452ffa2"],
    cwd=repo, capture_output=True, text=True, timeout=30,
)
assert r3.returncode != 0, "expected rc_t65 historical commit to fail closed"
combined3 = r3.stdout + "\n" + r3.stderr
assert "ERR-RC-RUNNER-HISTORICAL-REF-DRIFT" in combined3, f"missing ERR-RC-RUNNER-HISTORICAL-REF-DRIFT: {combined3}"
print("rc_t65_historical_ref_refused_ok")

# 4. Bogus ref on rc_t66_contract.sh -> must refuse fail-closed with ERR-RC-RUNNER-INVALID-REF.
r4 = subprocess.run(
    ["bash", "scripts/e2e/rc_t66_contract.sh", "this-is-not-a-revision-42"],
    cwd=repo, capture_output=True, text=True, timeout=30,
)
assert r4.returncode != 0, "expected rc_t66 bogus ref to fail closed"
combined4 = r4.stdout + "\n" + r4.stderr
assert "ERR-RC-RUNNER-INVALID-REF" in combined4, f"missing ERR-RC-RUNNER-INVALID-REF: {combined4}"
print("rc_t66_bogus_ref_refused_ok")
PY

# Case 5: Clean immutable export passes layered manifest audit + policy without producer checkout.
run_clean_export_manifest_and_policy() {
  (
    set -euo pipefail
    cd "$1"
    python3 -B scripts/manifest_audit.py
    python3 -B scripts/check-policy.py --skip-manifest
  )
}
run_case "clean_export_manifest_and_policy" "git_archive:${RESOLVED_COMMIT}:policy" "pass" \
  run_clean_export_manifest_and_policy "$EXPORT_DIR"

# Standalone verifier negative self-test on tampered JSONL, then verify real bundle.
TAMPER_DIR="$WORK_TMP/tampered_bundle"
cp -r "$OUT_DIR" "$TAMPER_DIR"
python3 -B - "$TAMPER_DIR/rc_t46_attempts.jsonl" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text(encoding="utf-8").splitlines()
p.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
PY
if "$0" --verify "$TAMPER_DIR" >/dev/null 2>&1; then
  printf '[FAIL] RC-T46 verifier accepted truncated JSONL bundle\n' >&2
  exit 1
fi
"$0" --verify "$OUT_DIR"
printf '[PASS] RC-T46 complete — redacted proof bundle retained at %s\n' "$OUT_DIR" >&2
