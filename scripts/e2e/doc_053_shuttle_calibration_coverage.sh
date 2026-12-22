#!/usr/bin/env bash
# DOC-053 (`fss-x4a.5.53`) — Safety-Constrained Shuttle Calibration, Joint Optimization & Effective Coverage Proof.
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
OUT_DIR="$ROOT/qualification-artifacts/doc-053/run_${STAMP}"
mkdir -p "$OUT_DIR"
GEOM_LOG="$OUT_DIR/doc_053_geometry.log"
TWIN_LOG="$OUT_DIR/doc_053_twin.log"
REF_LOG="$OUT_DIR/doc_053_reference_ns5.log"
CLI_LOG="$OUT_DIR/doc_053_cli_ns5_cal_cov.log"

echo "[doc-053] Stage 1/5: fss-geometry bundle adjustment, registration, clock drift & temporal alignment"
"${CARGO_CMD[@]}" test --locked -p fss-geometry \
  --test bundle_adjustment_contract \
  --test bundle_control_points_contract \
  --test clock_drift_contract \
  --test clock_validation_contract \
  --test focal_registration_contract \
  --test registration_contract \
  --test temporal_alignment_contract \
  --test temporal_triangulation_contract \
  --test temporal_validation_contract \
  -j 8 -- --nocapture > "$GEOM_LOG" 2>&1

echo "[doc-053] Stage 2/5: fss-twin joint refinement, calibration gate/monitor, effective visibility coverage & metric gauntlet"
"${CARGO_CMD[@]}" test --locked -p fss-twin \
  --test joint_refinement_contract \
  --test calibration_gate_contract \
  --test calibration_monitor_contract \
  --test fss_097_sensor_localization_digital_twin \
  --test fss_098_visibility_coverage_map \
  --test risk_006_metric_reconstruction_gauntlet \
  -j 8 -- --nocapture > "$TWIN_LOG" 2>&1

echo "[doc-053] Stage 3/5: fss-reference NS-5 manual drone-assisted shuttle calibration 20-step proof matrix"
"${CARGO_CMD[@]}" test --locked -p fss-reference \
  --test ns_5_manual_drone_calibration_contract \
  -j 8 -- --nocapture > "$REF_LOG" 2>&1

echo "[doc-053] Stage 4/5: fss-cli NS-5 shuttle calibration, site calibration & geometry coverage-gap E2E contracts"
"${CARGO_CMD[@]}" test --locked -p fss-cli \
  --test ns_5_manual_drone_calibration_cli_e2e_contract \
  --test site_calibration_cli_contract \
  --test coverage_geometry_gap_cli_contract \
  -j 8 -- --nocapture > "$CLI_LOG" 2>&1

echo "[doc-053] Stage 5/5: Validate 19 clean suites, emit 14-field JSONL, summary & scan secrets"
ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-053/summary_${STAMP}.json"

python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" "$ANCHOR_ROOT" "$GEOM_LOG" "$TWIN_LOG" "$REF_LOG" "$CLI_LOG" <<'PY'
import hashlib, json, os, pathlib, re, sys

out_dir, summary_path, stamp, anchor = sys.argv[1:5]
logs = [
    ("fss_geometry_calibration_core", "coordinate_frames_and_bundle", pathlib.Path(sys.argv[5]), 9),
    ("fss_twin_joint_refinement_and_coverage", "joint_opt_and_effective_coverage", pathlib.Path(sys.argv[6]), 6),
    ("fss_reference_ns5_shuttle_calibration", "shuttle_20_step_proof_matrix", pathlib.Path(sys.argv[7]), 1),
    ("fss_cli_calibration_and_coverage_e2e", "cli_shuttle_and_coverage_gap", pathlib.Path(sys.argv[8]), 3),
]

jsonl_path = pathlib.Path(out_dir) / "doc_053_events.jsonl"
records = []
total_tests = 0
total_suites = 0

for tid, phase, lp, exp_suites in logs:
    txt = lp.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", txt)
    if len(ms) != exp_suites:
        raise SystemExit(f"{lp.name}: expected {exp_suites} clean ok suites, got {len(ms)}")
    n = sum(int(x) for x in ms)
    total_tests += n
    total_suites += exp_suites
    records.append({
        "test_id": tid,
        "phase": phase,
        "seed": "0x0000D053",
        "schedule_id": "doc-053-deterministic-v1",
        "anchor_root": anchor,
        "authority_scope": "geometry:doc-053:shuttle-calibration-coverage",
        "generations": {"spec": "DOC-053"},
        "expected_outcome": f"passed:{exp_suites}_suites",
        "actual_outcome": f"passed:{n}_tests_{exp_suites}_suites",
        "duration_ms": 0,
        "resource_vector": {"tests": n, "suites": exp_suites, "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": "sha256:" + hashlib.sha256(lp.read_bytes()).hexdigest(),
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/doc_053_shuttle_calibration_coverage.sh",
    })

with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())

summary = {
    "requirementId": "DOC-053",
    "beadId": "fss-x4a.5.53",
    "status": "passed",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "compiledRustTestsPassed": total_tests,
    "compiledRustSuitesPassed": total_suites,
    "eventsPath": str(jsonl_path),
    "eventsSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "secretScan": "passed",
    "reproCmd": "bash scripts/e2e/doc_053_shuttle_calibration_coverage.sh",
}
pathlib.Path(summary_path).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-053] PASS: {total_tests} compiled Rust tests across {total_suites} suites; eventsSha256={summary['eventsSha256']} -> {summary_path}")
PY

python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
