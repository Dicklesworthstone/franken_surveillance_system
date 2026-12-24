#!/usr/bin/env bash
# DEC-MODEL-ROUTE-001 (`fss-x4a.30.108.9`) & GATE-050 (`fss-x4a.2.6` — Pure-Rust Model
# Runtime and Perception) End-to-End Qualification & Fail-Closed Decision Verifier.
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

MODE="${1-all}"
if (( $# > 1 )) || [[ "$MODE" != all && "$MODE" != dec && "$MODE" != gate050 ]]; then
  echo "usage: $0 [all|dec|gate050]" >&2
  exit 2
fi

FSS_GATE_SOURCE="$(python3 -B -m scripts.gate_010_evidence)"
export FSS_GATE_SOURCE
ANCHOR_ROOT="git:$(git rev-parse HEAD)"

if [[ "$MODE" == "all" || "$MODE" == "dec" ]]; then
  DEC_DIR="$ROOT/qualification-artifacts/dec-model-route-001/run_${STAMP}"
  mkdir -p "$(dirname "$DEC_DIR")"
  mkdir "$DEC_DIR"
  DEC_JSONL="$DEC_DIR/dec_model_route_001_events.jsonl"
  : > "$DEC_JSONL"
  echo "[dec-model-route-001] Running pure-Rust model routing/scheduler/decision-card contract suites..."
  TOTAL_TESTS=0
  TOTAL_SUITES=0
  for spec in \
    "fss-core|2|--test decision_card_contract --test schema_decision_card_v1_contract" \
    "fss-model-ir|1|--test fss_148_model_decision_cards_contract" \
    "fss-reference|1|--test fss_150_model_scheduler_contract" \
    "fss-tensor|2|--test model_inv_008_hard_resource_envelopes --test test_model_host_001_proof_family"; do
    IFS="|" read -r pkg exp args <<< "$spec"
    log="$DEC_DIR/${pkg}.log"
    echo "[dec-model-route-001]   ${pkg} ${args}"
    # shellcheck disable=SC2086
    "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" $args > "$log" 2>&1
    parsed="$(python3 - "$log" "$exp" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
exp = int(sys.argv[2])
p, s = 0, 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        p += int(m.group(1)); s += 1
if s != exp or p == 0:
    raise SystemExit(f"expected {exp} clean suites, got s={s} p={p}")
print(f"{p} {s}")
PY
)"
    p="${parsed%% *}"; s="${parsed##* }"
    TOTAL_TESTS=$((TOTAL_TESTS + p)); TOTAL_SUITES=$((TOTAL_SUITES + s))
    python3 - "$DEC_JSONL" "$pkg" "$args" "$p" "$s" "$log" "$ANCHOR_ROOT" <<'PY'
import hashlib, json, pathlib, sys
jsonl, pkg, args, p, s, log, anchor = sys.argv[1:8]
h = "sha256:" + hashlib.sha256(pathlib.Path(log).read_bytes()).hexdigest()
rec = {"stage": pkg, "args": args, "passed": int(p), "suites": int(s), "anchor": anchor, "artifact_hash": h}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
PY
  done
  python3 "$ROOT/scripts/secret_leak_scan.py" "$DEC_DIR"
  DEC_SUMMARY="$ROOT/qualification-artifacts/dec-model-route-001/summary_${STAMP}.json"
  python3 - "$DEC_SUMMARY" "$DEC_JSONL" "$STAMP" "$ANCHOR_ROOT" "$TOTAL_TESTS" "$TOTAL_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
from scripts.gate_010_evidence import model_stages, recheck, routing_scope
from scripts.qualification_receipt import atomic_write_bytes
sp, jsonl, stamp, anchor, tests, suites = sys.argv[1:7]
ev = [json.loads(l) for l in pathlib.Path(jsonl).read_text(encoding="utf-8").splitlines() if l.strip()]
agg = "sha256:" + hashlib.sha256("".join(e["artifact_hash"] for e in ev).encode("utf-8")).hexdigest()
doc = {
    **routing_scope(),
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "sourceBasis": recheck(pathlib.Path.cwd(), anchor),
    "compiledRustTestsPassed": int(tests),
    "compiledRustSuitesPassed": int(suites),
    "bundleSha256": agg,
    "eventsJsonl": jsonl,
}
model_stages(pathlib.Path.cwd(), pathlib.Path(jsonl).parent, doc, anchor)
if doc["sourceBasis"] != recheck(pathlib.Path.cwd(), anchor):
    raise SystemExit("routing inputs changed before publication")
atomic_write_bytes(sp, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode())
print(f"[DEC-MODEL-ROUTE-001] PASS: {tests} Rust tests across {suites} suites; bundleSha256={agg} -> {sp}")
PY
fi

if [[ "$MODE" == "all" || "$MODE" == "gate050" ]]; then
  G_DIR="$ROOT/qualification-artifacts/gate-050/run_${STAMP}"
  mkdir -p "$(dirname "$G_DIR")"
  mkdir "$G_DIR"
  G_JSONL="$G_DIR/gate_050_events.jsonl"
  : > "$G_JSONL"
  echo "[gate-050] Stage 1/5: Constitutional guards + pure-Rust foreign-runtime closure scan"
  {
    python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
    python3 "$ROOT/scripts/semantic_plane_checker.py"
    python3 "$ROOT/scripts/schema_validate.py"
    python3 "$ROOT/scripts/dependency_closure_scanner.py" --require-resolved-runtime
    python3 "$ROOT/scripts/check-policy.py" --skip-manifest
    python3 "$ROOT/scripts/manifest_audit.py"
  } > "$G_DIR/g050-01-constitutional.log" 2>&1

  echo "[gate-050] Stage 2/5: Verify all GATE-050 blocking prerequisites closed & retained QL-MODEL-001 + DEC-MODEL-ROUTE-001 + GATE-010 proofs intact"
  br show fss-x4a.2.6 --format json > "$G_DIR/gate050_bead_snapshot.json"
  python3 - "$ROOT" "$G_DIR/gate050_bead_snapshot.json" "$G_DIR/g050-01-constitutional.log" "$G_DIR/g050-02-prereqs.json" "$TOOLCHAIN" > "$G_DIR/g050-02-prereqs.log" 2>&1 <<'PY'
import json, pathlib, subprocess, sys
from scripts.gate_010_evidence import blockers, constitution, model_prerequisites, recheck
root = pathlib.Path(sys.argv[1])
snap = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))[0]
out_json = pathlib.Path(sys.argv[4])
toolchain = sys.argv[5]

blocking = blockers(root, "fss-x4a.2.6", snap)
if not {"fss-x4a.30.108.9", "fss-x4a.2.2"} <= set(blocking):
    raise SystemExit("wrong or incomplete GATE-050 dependency snapshot")
schema = constitution(pathlib.Path(sys.argv[3]).read_bytes())
head = "git:" + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
source = recheck(root, head)
if source["toolchainChannel"] != toolchain:
    raise SystemExit("wrong model toolchain")
proofs = model_prerequisites(root, source, schema)

# Verify zero foreign production runtime crates in Cargo.lock (onnxruntime/ort/torch/tensorflow/opencv/ffmpeg-next)
lock_text = (root / "Cargo.lock").read_text(encoding="utf-8")
forbidden = [f'name = "{pkg}"' for pkg in ("ort", "onnxruntime", "tch", "tensorflow", "opencv", "ffmpeg-next")]
found = [f for f in forbidden if f in lock_text]
if found:
    raise SystemExit(f"forbidden foreign production runtimes found in Cargo.lock: {found}")

payload = {
    "closedBlockingDependencies": len(blocking),
    "blockingDependencyIds": blocking,
    **source,
    "constitutionDigest": schema,
    **proofs,
    "foreignProductionRuntimesInCargoLock": 0,
}
out_json.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[PASS] Verified all {len(blocking)} GATE-050 blocking deps closed + QL-MODEL-001 + DEC-MODEL-ROUTE-001 + GATE-010 + 0 foreign runtimes in Cargo.lock")
PY
  cat "$G_DIR/g050-02-prereqs.log"

  echo "[gate-050] Stage 3/5: Live compiled pure-Rust model runtime, scalar/optimized differential, OOM/cancel, and rollback suites"
  TOTAL_TESTS=0
  TOTAL_SUITES=0
  for spec in \
    "fss-model-ir|1|--test fss_148_model_decision_cards_contract" \
    "fss-tensor|3|--test model_inv_008_hard_resource_envelopes --test test_model_host_001_proof_family --test fss_120_source_to_tensor_lineage_contract" \
    "fss-reference|2|--test fss_150_model_scheduler_contract --test planned_scalar_contract" \
    "fss-object|2|--test model_package_contract --test model_license_policy_contract"; do
    IFS="|" read -r pkg exp args <<< "$spec"
    log="$G_DIR/g050-03-${pkg}.log"
    echo "[gate-050]   ${pkg} ${args}"
    # shellcheck disable=SC2086
    "${CARGO_CMD[@]}" test --locked -j 8 -p "$pkg" $args > "$log" 2>&1
    parsed="$(python3 - "$log" "$exp" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
exp = int(sys.argv[2])
p, s = 0, 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        p += int(m.group(1)); s += 1
if s != exp or p == 0:
    raise SystemExit(f"expected {exp} clean suites, got s={s} p={p}")
print(f"{p} {s}")
PY
)"
    p="${parsed%% *}"; s="${parsed##* }"
    TOTAL_TESTS=$((TOTAL_TESTS + p)); TOTAL_SUITES=$((TOTAL_SUITES + s))
    python3 - "$G_JSONL" "$pkg" "$args" "$p" "$s" "$log" "$ANCHOR_ROOT" <<'PY'
import hashlib, json, pathlib, sys
jsonl, pkg, args, p, s, log, anchor = sys.argv[1:8]
h = "sha256:" + hashlib.sha256(pathlib.Path(log).read_bytes()).hexdigest()
rec = {"stage": pkg, "args": args, "passed": int(p), "suites": int(s), "anchor": anchor, "artifact_hash": h}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
PY
  done

  echo "[gate-050] Stage 4/5: Secret-leak scan on all retained GATE-050 artifacts"
  python3 "$ROOT/scripts/secret_leak_scan.py" "$G_DIR"

  echo "[gate-050] Stage 5/5: Verify GATE-050 decision before publication"
  DECISION_PATH="$ROOT/qualification-artifacts/gate-050/decision_${STAMP}.json"
  python3 - "$ROOT" "$DECISION_PATH" "$G_JSONL" "$G_DIR/g050-02-prereqs.json" "$STAMP" "$TOOLCHAIN" "$TOTAL_TESTS" "$TOTAL_SUITES" <<'PY'
import copy, hashlib, json, pathlib, sys
from scripts.gate_010_evidence import blockers, constitution, decode, exact, model_prerequisites, model_stages, recheck
from scripts.qualification_receipt import atomic_write_bytes
root = pathlib.Path(sys.argv[1])
decision_path = pathlib.Path(sys.argv[2])
jsonl = pathlib.Path(sys.argv[3])
prereqs = decode(pathlib.Path(sys.argv[4]).read_bytes())
stamp, toolchain, total_tests, total_suites = sys.argv[5], sys.argv[6] or "pinned-nightly", int(sys.argv[7]), int(sys.argv[8])
events = [json.loads(l) for l in jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
bundle_sha = "sha256:" + hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()

FORBIDDEN_OVERCLAIMS = (
    "cuda_gpu_accelerated_qualified",
    "live_vlm_cloud_effect_authority_qualified",
    "untrained_real_footage_field_recall_qualified",
    "release_candidate_qualified",
)

def digest_of(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "decisionDigest"}
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()

decision = {
    "gateId": "GATE-050",
    "beadId": "fss-x4a.2.6",
    "title": "Pure-Rust model runtime and perception",
    "verdict": "passed_narrow_with_exclusions",
    "scope": "pure_rust_cpu_model_runtime_and_perception_narrow_with_exclusions",
    "enumeratedClaimCells": [
        "pure_rust_model_package_and_license_policy_enforcement",
        "scalar_vs_optimized_kernel_numeric_differential_and_memory_plan",
        "dec_model_route_001_shadow_canary_rollback_and_scalar_fallback",
        "bounded_model_host_oom_cancellation_and_resource_envelopes",
        "zero_foreign_production_inference_runtimes_in_cargo_lock",
    ],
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
    "prereqProofs": {
        "qlModel001Receipt": prereqs["qlModel001Receipt"],
        "decModelRoute001Summary": prereqs["decModelRoute001Summary"],
        "gate010Decision": prereqs["gate010Decision"],
    },
    "foreignProductionRuntimesInCargoLock": prereqs["foreignProductionRuntimesInCargoLock"],
    "liveVerification": {
        "compiledRustTestsPassed": total_tests,
        "compiledRustSuitesPassed": total_suites,
        "stages": len(events),
        "bundleSha256": bundle_sha,
        "eventsJsonl": str(jsonl.relative_to(root)),
    },
    "negativeEvidenceAndExclusions": [
        "CPU pure-Rust scalar and safe-SIMD reference execution on linux-x86_64 only; CUDA/Metal/WebGPU hardware backends remain excluded.",
        "Synthetic and lab-fixture perception evaluation only; real customer-camera field recall evaluation remains excluded until real-footage corpora are qualified.",
        "No VLM or perception model output may trigger an effect directly; all model outputs remain cognition-plane derived evidence only.",
    ],
    "residualRisks": [
        "Any Cargo.lock, model-IR operator table, or schema constitution change invalidates this decision.",
    ],
    "expiryTriggers": [
        "the admitted Git generation or any stage in its retained proofs changes",
        "Cargo.lock digest changes",
        "schema constitutionDigest changes",
        "any foreign inference runtime enters Cargo.lock",
        "any GATE-050 prerequisite bead reopens",
    ],
    "publicClaimConsequences": "Only the listed pure-Rust CPU and perception checks passed on this host. GPU acceleration, field recall and release readiness remain outside this decision.",
    "safeNextAction": "Proceed to GATE-040 (Media and archive durability via DEC-ATP-* and DEC-ARCHIVE-OBJECT-001) and GATE-060 (Event and alert correctness).",
    "reproCmd": "bash scripts/e2e/dec_model_route_001_and_gate_050.sh gate050",
}
decision["decisionDigest"] = digest_of(decision)

def verify(doc: dict, exp_lock: str) -> list[str]:
    errs = []
    if doc.get("gateId") != "GATE-050":
        errs.append("wrong gateId")
    if doc.get("decisionDigest") != digest_of(doc):
        errs.append("decisionDigest mismatch")
    if doc.get("closedBlockingDependencies") != len(prereqs["blockingDependencyIds"]):
        errs.append("incomplete blocking prerequisites")
    live = doc.get("liveVerification", {})
    tests = live.get("compiledRustTestsPassed")
    if (type(tests) is not int or tests < 8 or live.get("compiledRustSuitesPassed") != 8
            or live.get("stages") != 4 or tests != sum(e["passed"] for e in events)):
        errs.append("incomplete live verification")
    if doc.get("generations", {}).get("cargoLockDigest") != exp_lock:
        errs.append("Cargo.lock drift")
    if doc.get("foreignProductionRuntimesInCargoLock", 1) != 0:
        errs.append("foreign production runtime detected")
    over = [c for c in FORBIDDEN_OVERCLAIMS if c in set(doc.get("enumeratedClaimCells", []))]
    if over:
        errs.append(f"forbidden overclaim: {over}")
    return errs

lock = prereqs["cargoLockDigest"]
errors = verify(decision, lock)
if errors:
    raise SystemExit(f"GATE-050 verification failed: {errors}")

def reject(doc, reason, expected_lock=lock):
    if reason not in verify(doc, expected_lock):
        raise SystemExit(f"verifier missed fault: {reason}")

t1 = copy.deepcopy(decision)
t1["liveVerification"]["compiledRustTestsPassed"] = 0
reject(t1, "decisionDigest mismatch")
t1["decisionDigest"] = digest_of(t1)
reject(t1, "incomplete live verification")
t2 = dict(decision, foreignProductionRuntimesInCargoLock=1)
t2["decisionDigest"] = digest_of(t2)
reject(t2, "foreign production runtime detected")
t3 = copy.deepcopy(decision)
t3["enumeratedClaimCells"].append("cuda_gpu_accelerated_qualified")
t3["decisionDigest"] = digest_of(t3)
reject(t3, "forbidden overclaim: ['cuda_gpu_accelerated_qualified']")
reject(decision, "Cargo.lock drift", "sha256:" + "0" * 64)

source = recheck(root, prereqs["sourceAnchor"])
schema = constitution((jsonl.parent / "g050-01-constitutional.log").read_bytes())
if (decision["generations"] != {**source, "constitutionDigest": schema}
        or decision["blockingDependencyIds"] != blockers(root, "fss-x4a.2.6")
        or decision["closedBlockingDependencies"] != len(decision["blockingDependencyIds"])
        or not exact(decision["prereqProofs"], model_prerequisites(root, source, schema))):
    raise SystemExit("GATE-050 prerequisites changed during execution")
model_stages(root, jsonl.parent, decision["liveVerification"], source["sourceAnchor"], live=True)
atomic_write_bytes(decision_path, (json.dumps(decision, indent=2, sort_keys=True) + "\n").encode())
print(f"[gate-050] PASS: {prereqs['closedBlockingDependencies']} closed prereqs + {total_tests} live Rust tests ({total_suites} suites) + 0 foreign runtimes + 5/5 fail-closed faults; decisionDigest={decision['decisionDigest']} -> {decision_path}")
PY
fi
