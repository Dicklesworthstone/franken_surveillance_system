#!/usr/bin/env bash
# GATE-010 (`fss-x4a.2.2`) — Deterministic Walking Skeleton Gate Decision & Fail-Closed Verifier.
#
# Decision scope:
#   "deterministic_walking_skeleton_t0_narrow_with_exclusions"
#
# Verifies:
#   1. Every blocking dependency of GATE-010 (`fss-x4a.2.2`) is `closed`.
#   2. Retained passing proof bundles for WPQ-010, DOC-003, TEST-REPLAY-001, and all 8
#      GATE-010 SCHEMA-* realizations exist with valid SHA-256 bundle digests and matching
#      Cargo.lock / constitution identity.
#   3. Live constitutional guards (zero-unsafe, semantic-plane isolation, schema constitution,
#      asupersync concurrency guard, no-zero-cargo-theater).
#   4. Live compiled pure-Rust walking-skeleton suites across TEST-CONTRACT-001,
#      SLO-QUIESCENCE-001 (`Gate010Verdict`), ADP-REPLAY-001, ADP-FILE-001, doctor0/doctor,
#      status, and full real-binary `lab_pipeline` (including 29-row crash/cancellation matrix).
#   5. Standalone fail-closed decision verifier + 4-case fault matrix (tamper, missing prereq,
#      Cargo.lock drift, overclaimed readiness).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export CARGO_TERM_COLOR=never

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
else
  CARGO_CMD=(cargo --offline)
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/gate-010/run_${STAMP}"
mkdir -p "$(dirname "$OUT_DIR")"
mkdir "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/gate_010_events.jsonl"
: > "$EVENTS_JSONL"

FSS_GATE_SOURCE="$(python3 -B -m scripts.gate_010_evidence)"
export FSS_GATE_SOURCE
ANCHOR_ROOT="git:$(git rev-parse HEAD)"
TOTAL_RUST_TESTS=0
TOTAL_RUST_SUITES=0

record_event() {
  local test_id="$1" phase="$2" expected="$3" actual="$4" dur_ms="$5" log_path="$6" repro="$7"
  python3 - "$EVENTS_JSONL" "$test_id" "$phase" "$ANCHOR_ROOT" "$expected" "$actual" "$dur_ms" "$log_path" "$repro" <<'PY'
import pathlib, sys
from scripts.gate_010_evidence import record_walk_event, walk_event
jsonl, test_id, phase, anchor, expected, actual, dur_ms, log_path, repro = sys.argv[1:10]
data = pathlib.Path(log_path).read_bytes()
event = walk_event(test_id, phase, anchor, expected, actual, int(dur_ms), data, repro)
record_walk_event(pathlib.Path(jsonl), event)
PY
}

run_rust_stage() {
  local stage_id="$1" phase="$2" pkg="$3" expected_suites="$4"
  shift 4
  local log_path="$OUT_DIR/${stage_id}.log"
  local t0 t1 dur_ms parsed passed suites
  echo "[gate-010] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  parsed="$(python3 - "$log_path" "$expected_suites" <<'PY'
import pathlib, re, sys
log_path = pathlib.Path(sys.argv[1])
expected_suites = int(sys.argv[2])
text = log_path.read_text(encoding="utf-8", errors="replace")
passed_total = 0
suites_seen = 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != expected_suites or passed_total == 0:
    raise SystemExit(f"expected {expected_suites} clean suites, got suites={suites_seen} passed={passed_total}")
print(f"{passed_total} {suites_seen}")
PY
)"
  passed="${parsed%% *}"
  suites="${parsed##* }"
  TOTAL_RUST_TESTS=$((TOTAL_RUST_TESTS + passed))
  TOTAL_RUST_SUITES=$((TOTAL_RUST_SUITES + suites))
  record_event "$stage_id" "$phase" "passed:${suites}_suites" "passed:${passed}_tests_${suites}_suites" "$dur_ms" "$log_path" \
    "cargo --offline test --locked -p ${pkg} $*"
}

echo "[gate-010] Stage 1/7: Constitutional & static policy guards"
t0="$(python3 -c 'import time; print(time.time_ns())')"
{
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
  python3 "$ROOT/scripts/semantic_plane_checker.py"
  python3 "$ROOT/scripts/schema_validate.py"
  python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
  python3 "$ROOT/scripts/no_zero_cargo_theater_checker.py"
} > "$OUT_DIR/g010-01-constitutional.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "g010-01-constitutional" "constitutional_guards" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/g010-01-constitutional.log" "python3 scripts/semantic_plane_checker.py && python3 scripts/schema_validate.py"

echo "[gate-010] Stage 2/7: Verify all GATE-010 blocking prerequisites closed & retained proofs intact"
t0="$(python3 -c 'import time; print(time.time_ns())')"
br show fss-x4a.2.2 --format json > "$OUT_DIR/gate010_bead_snapshot.json"
python3 - "$ROOT" "$OUT_DIR/gate010_bead_snapshot.json" "$OUT_DIR/g010-01-constitutional.log" "$OUT_DIR/g010-02-prereqs.json" > "$OUT_DIR/g010-02-prereqs.log" 2>&1 <<'PY'
import json, pathlib, subprocess, sys
from scripts.gate_010_evidence import blockers, constitution, prerequisites, recheck
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[4])
blocking = blockers(root, "fss-x4a.2.2", snap)
constitution_digest = constitution(pathlib.Path(sys.argv[3]).read_bytes())
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
source = recheck(root, head)
prereq_proofs = prerequisites(root, source, constitution_digest)

payload = {
    "closedBlockingDependencies": len(blocking),
    "blockingDependencyIds": blocking,
    **source,
    "constitutionDigest": constitution_digest,
    "prereqProofs": prereq_proofs,
}
out_json.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified all {len(blocking)} GATE-010 blocking deps closed + {len(prereq_proofs)} retained proof bundles")
PY
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "g010-02-prereqs" "prerequisite_closure_and_retained_proofs" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/g010-02-prereqs.log" "br show fss-x4a.2.2"

# Stage 3/7: TEST-CONTRACT-001 (canonical ID/time/event/effect state-machine property tests)
run_rust_stage "g010-03-test-contract-001" "test_contract_001" "fss-core" 1 \
  --test contract_property_family

# Stage 4/7: SLO-QUIESCENCE-001 (Gate010Verdict & zero residual tasks/descriptors)
run_rust_stage "g010-04-slo-quiescence-001" "slo_quiescence_001_gate010_verdict" "fss-qual-sim" 1 \
  --test slo_quiescence_001_qualification_contract

# Stage 5/7: ADP-REPLAY-001, ADP-FILE-001, and doctor0/doctor deployment contracts
run_rust_stage "g010-05-adapters-and-doctor" "adapters_and_doctor_contracts" "fss-reference" 4 \
  --test adapter_replay_contract \
  --test file_ingest_fault_contract \
  --test doctor0_deployment_inspect \
  --test doctor_deployment_contract

# Stage 6/7: Full real-binary walking skeleton (`lab_pipeline` 29-row crash/cancel matrix + CLI doctor/status)
run_rust_stage "g010-06-cli-walking-skeleton" "cli_walking_skeleton_crash_cancel_matrix" "fss-cli" 3 \
  --test lab_pipeline \
  --test doctor_cli_contract \
  --test status_real_root \
  -- --test-threads=2

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

DECISION_PATH="$ROOT/qualification-artifacts/gate-010/decision_${STAMP}.json"
echo "[gate-010] Stage 7/7: Verify all seven records before publishing the decision"
python3 - "$ROOT" "$DECISION_PATH" "$EVENTS_JSONL" "$OUT_DIR/g010-02-prereqs.json" "$STAMP" "$TOOLCHAIN" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import copy, hashlib, json, pathlib, sys, time
from scripts.gate_010_evidence import (
    decode, recheck, record_walk_event, verify_walk, verify_walk_scope,
    walk_digest, walk_event, walk_fault_log, walk_scope,
)
from scripts.qualification_receipt import atomic_write_bytes

started = time.monotonic_ns()
root = pathlib.Path(sys.argv[1])
decision_path = pathlib.Path(sys.argv[2])
events_jsonl = pathlib.Path(sys.argv[3])
prereqs = decode(pathlib.Path(sys.argv[4]).read_bytes())
stamp = sys.argv[5]
toolchain = sys.argv[6] or "pinned-nightly"
total_tests = int(sys.argv[7])
total_suites = int(sys.argv[8])

events = [json.loads(l) for l in events_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
bundle_sha = "sha256:" + hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()

FORBIDDEN_OVERCLAIMS = (
    "live_camera_hardware_qualified",
    "gpu_inference_qualified",
    "remote_vendor_cloud_qualified",
    "release_candidate_qualified",
    "cross_platform_release_qualified",
)

decision = {
    **walk_scope(),
    "timestampUtc": stamp,
    "generations": {
        "sourceAnchor": prereqs["sourceAnchor"],
        "sourceTree": prereqs["sourceTree"],
        "manifestRoot": prereqs["manifestRoot"],
        "cargoLockDigest": prereqs["cargoLockDigest"],
        "toolchainChannel": toolchain,
        "constitutionDigest": prereqs["constitutionDigest"],
    },
    "closedBlockingDependencies": prereqs["closedBlockingDependencies"],
    "blockingDependencyIds": prereqs["blockingDependencyIds"],
    "prereqProofs": prereqs["prereqProofs"],
    "liveVerification": {
        "compiledRustTestsPassed": total_tests,
        "compiledRustSuitesPassed": total_suites,
        "stages": len(events),
        "bundleSha256": bundle_sha,
        "eventsJsonl": str(events_jsonl.relative_to(root)),
    },
}
decision["decisionDigest"] = walk_digest(decision)

def verify_gate010_decision(doc: dict, expected_lock: str) -> list[str]:
    errs = []
    if doc.get("gateId") != "GATE-010":
        errs.append("wrong gateId")
    if doc.get("verdict") != "passed_narrow_with_exclusions":
        errs.append("verdict must be passed_narrow_with_exclusions")
    if doc.get("decisionDigest") != walk_digest(doc):
        errs.append("decisionDigest mismatch (tamper detected)")
    if doc.get("closedBlockingDependencies") != len(prereqs["blockingDependencyIds"]):
        errs.append("incomplete blocking prerequisite closure")
    if doc.get("generations", {}).get("cargoLockDigest") != expected_lock:
        errs.append("Cargo.lock digest drift")
    try:
        verify_walk_scope(doc)
    except ValueError as exc:
        errs.append(str(exc))
    cells = set(doc.get("enumeratedClaimCells", []))
    over = sorted(c for c in FORBIDDEN_OVERCLAIMS if c in cells)
    if over:
        errs.append(f"forbidden overclaimed readiness cells: {over}")
    if doc.get("liveVerification", {}).get("compiledRustTestsPassed", 0) <= 0:
        errs.append("zero compiled Rust tests")
    return errs

# 1. Nominal verification
nominal_errs = verify_gate010_decision(decision, prereqs["cargoLockDigest"])
if nominal_errs:
    raise SystemExit(f"nominal GATE-010 verification failed: {nominal_errs}")

# 2. Fail-closed fault matrix
faults = []
# Fault A: tampered decision field without re-signing
tampered = copy.deepcopy(decision)
tampered["liveVerification"]["compiledRustTestsPassed"] = 999999
faults.append(("tamper_detected", verify_gate010_decision(tampered, prereqs["cargoLockDigest"])))

# Fault B: missing prerequisite closure
missing_prereq = copy.deepcopy(decision)
missing_prereq["closedBlockingDependencies"] -= 1
missing_prereq["decisionDigest"] = walk_digest(missing_prereq)
faults.append(("missing_prereq_rejected", verify_gate010_decision(missing_prereq, prereqs["cargoLockDigest"])))

# Fault C: Cargo.lock drift
faults.append(("cargo_lock_drift_rejected", verify_gate010_decision(decision, "sha256:" + "0" * 64)))

# Fault D: overclaimed readiness
overclaimed = copy.deepcopy(decision)
overclaimed["enumeratedClaimCells"].append("live_camera_hardware_qualified")
overclaimed["decisionDigest"] = walk_digest(overclaimed)
faults.append(("overclaimed_readiness_rejected", verify_gate010_decision(overclaimed, prereqs["cargoLockDigest"])))

log = walk_fault_log(faults, decision["decisionDigest"])
atomic_write_bytes(events_jsonl.parent / "g010-07-decision-verify.log", log)
outcome = "passed:nominal_plus_4_faults"
final = walk_event("g010-07-decision-verify", "decision_emission_and_fault_matrix",
                   prereqs["sourceAnchor"], outcome, outcome, (time.monotonic_ns() - started) // 1_000_000,
                   log, decision["reproCmd"])
record_walk_event(events_jsonl, final)
source = recheck(root, prereqs["sourceAnchor"])
verify_walk(root, decision, source, prereqs["constitutionDigest"])
atomic_write_bytes(decision_path, (json.dumps(decision, indent=2, sort_keys=True) + "\n").encode())
print(log.decode(), end="")
print(f"[gate-010] PASS: {prereqs['closedBlockingDependencies']} closed prereqs + {total_tests} live Rust tests ({total_suites} suites) + 4/4 fail-closed verifier faults; decisionDigest={decision['decisionDigest']} -> {decision_path}")
PY
