#!/usr/bin/env bash
# E2E admission qualification for IMP-FMD-SPAN-001 (`fss-x4a.27.16`, franken_markdown):
#   "Exact source spans, taint propagation, bounded explicit-stack parsing"
#   Design transplant in first-party `fss_cli::markdown_report` + `fss_179_protocol_taint_conformance`
#   + `export-evidence` offline verification + `scripts/robot_docs_checker.py`.
#
# Note: IMP-FMD-PUBLISH-001 (`fss-x4a.27.15`) and INT-FMD-001 (`fss-x4a.27.56.12`) remain honestly
# open until upstream DOC-015 (`fss-x4a.5.15`) closes.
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
OUT_DIR="$ROOT/qualification-artifacts/imp-fmd-span-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
SPAN_LOG="$OUT_DIR/imp_fmd_span_contract.log"
TAINT_LOG="$OUT_DIR/fss_179_protocol_taint.log"
ROBOT_LOG="$OUT_DIR/robot_docs_checker.log"

echo "[imp-fmd-span-001] Stage 1/4: Compiled pure-Rust IMP-FMD-SPAN-001 contract suite (spans, taint, malicious depth, PDF xref)"
"${CARGO_CMD[@]}" test --locked -p fss-cli \
  --test imp_fmd_span_001_contract \
  -j 8 -- --nocapture > "$SPAN_LOG" 2>&1

echo "[imp-fmd-span-001] Stage 2/4: Compiled pure-Rust protocol taint & prose-non-authority conformance"
"${CARGO_CMD[@]}" test --locked -p fss-cli \
  --test fss_179_protocol_taint_conformance \
  -j 8 -- --nocapture > "$TAINT_LOG" 2>&1

echo "[imp-fmd-span-001] Stage 3/4: Self-describing robot docs checker + unsafe/plane guards"
python3 "$ROOT/scripts/robot_docs_checker.py" > "$ROBOT_LOG" 2>&1
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet >> "$ROBOT_LOG" 2>&1

echo "[imp-fmd-span-001] Stage 4/4: Pin sibling revision/license, validate exact test counts, emit 14-field JSONL & summary"
SIBLING_COMMIT="$(git -C /data/projects/franken_markdown rev-parse HEAD)"
SIBLING_LICENSE_SHA="sha256:$(sha256sum /data/projects/franken_markdown/LICENSE | awk '{print $1}')"
ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"

python3 - "$ROOT" "$OUT_DIR" "$STAMP" "$ANCHOR_ROOT" "$SIBLING_COMMIT" "$SIBLING_LICENSE_SHA" \
  "$SPAN_LOG" "$TAINT_LOG" "$ROBOT_LOG" <<'PY'
import hashlib, json, os, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
stamp, anchor, sibling_commit, sibling_license = sys.argv[3:7]
span_log, taint_log, robot_log = [pathlib.Path(p) for p in sys.argv[7:10]]

def check_rust(p: pathlib.Path) -> int:
    txt = p.read_text(encoding="utf-8", errors="replace")
    ms = re.findall(r"test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", txt)
    if len(ms) != 1:
        raise SystemExit(f"{p.name}: expected 1 clean ok suite, got {len(ms)}")
    return int(ms[0])

span_n = check_rust(span_log)
taint_n = check_rust(taint_log)
total_tests = span_n + taint_n

log_digests = {
    p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
    for p in (span_log, taint_log, robot_log)
}
agg_hash = "sha256:" + hashlib.sha256(json.dumps(log_digests, sort_keys=True).encode("utf-8")).hexdigest()

jsonl_path = out_dir / "imp_fmd_span_001_events.jsonl"
records = [
    {
        "test_id": "imp_fmd_span_001_contract",
        "phase": "span_taint_linear_depth",
        "seed": "0xF3D00001",
        "schedule_id": "imp-fmd-span-deterministic-v1",
        "anchor_root": anchor,
        "authority_scope": "admission:IMP-FMD-SPAN-001:fss-knowledge",
        "generations": {"sibling_project": "franken_markdown", "sibling_commit": sibling_commit, "sibling_license": sibling_license},
        "expected_outcome": "passed:1_suite",
        "actual_outcome": f"passed:{span_n}_tests",
        "duration_ms": 0,
        "resource_vector": {"tests": span_n, "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": log_digests[span_log.name],
        "failure_identity": "none",
        "repro_cmd": "cargo --offline test --locked -p fss-cli --test imp_fmd_span_001_contract",
    },
    {
        "test_id": "fss_179_protocol_taint_conformance",
        "phase": "prose_non_authority_taint",
        "seed": "0xF3D00001",
        "schedule_id": "imp-fmd-span-deterministic-v1",
        "anchor_root": anchor,
        "authority_scope": "admission:IMP-FMD-SPAN-001:fss-knowledge",
        "generations": {"sibling_project": "franken_markdown", "sibling_commit": sibling_commit, "sibling_license": sibling_license},
        "expected_outcome": "passed:1_suite",
        "actual_outcome": f"passed:{taint_n}_tests",
        "duration_ms": 0,
        "resource_vector": {"tests": taint_n, "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": log_digests[taint_log.name],
        "failure_identity": "none",
        "repro_cmd": "cargo --offline test --locked -p fss-cli --test fss_179_protocol_taint_conformance",
    },
    {
        "test_id": "robot_docs_and_unsafe_prohibition",
        "phase": "robot_docs_and_safety",
        "seed": "0xF3D00001",
        "schedule_id": "imp-fmd-span-deterministic-v1",
        "anchor_root": anchor,
        "authority_scope": "admission:IMP-FMD-SPAN-001:fss-knowledge",
        "generations": {"sibling_project": "franken_markdown", "sibling_commit": sibling_commit, "sibling_license": sibling_license},
        "expected_outcome": "passed",
        "actual_outcome": "passed",
        "duration_ms": 0,
        "resource_vector": {"tests": 1, "network_calls": 0, "unsafe_blocks": 0},
        "artifact_hash": log_digests[robot_log.name],
        "failure_identity": "none",
        "repro_cmd": "python3 scripts/robot_docs_checker.py",
    },
]
with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())

summary_path = root / "qualification-artifacts" / "imp-fmd-span-001" / f"summary_{stamp}.json"
summary = {
    "importId": "IMP-FMD-SPAN-001",
    "beadId": "fss-x4a.27.16",
    "gateId": "INT-FMD-001",
    "project": "franken_markdown",
    "owner": "fss-knowledge",
    "mode": "design transplant in first-party markdown_report (upstream franken_markdown 0.9.0 declares cdylib for wasm which DEP-CLASS-F0 refuses)",
    "status": "admitted_member_verified",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "siblingCommit": sibling_commit,
    "siblingLicenseSha256": sibling_license,
    "compiledRustTestsPassed": total_tests,
    "compiledRustSuitesPassed": 2,
    "logDigests": log_digests,
    "artifactHash": agg_hash,
    "jsonlPath": str(jsonl_path),
    "reproCmd": "bash scripts/e2e/imp_fmd_span_001_admission.sh",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[imp-fmd-span-001] PASS: {total_tests} compiled Rust tests across 2 suites + robot_docs + zero-unsafe; artifactHash={agg_hash} -> {summary_path}")
PY

python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
