#!/usr/bin/env bash
# E2E admission qualification for IMP-FMCP-COGNITIVE-001 (`fss-x4a.27.43`, fastmcp_rust):
#   "one bounded request-owned semantic operation registry projected identically across
#    CLI and MCP with transport-specific qualification"
#
# Executes first-party pure-Rust contracts covering:
#   1. Transport-specific registry projection, fail-closed omission & narrower-guarantee disclosure
#      (`imp_fmcp_cognitive_001_contract`)
#   2. Request-owned Asupersync regions, cancellation, duplicate-ID & non-truncating ceilings
#      (`fss_177_mcp_request_regions_contract`)
#   3. Live binary CLI <-> MCP byte-identical semantic parity (`mcp_cli_contract`)
#   4. Live binary WP-180 control-plane conformance (`fss_177_180_mcp_control_plane_conformance`:
#      live ping/cancel/SIGKILL reconnect/taint/zero-escape-hatch 14-tool allowlist)
#   5. Universal envelope dispatch parity (`fss-qual-sim` `fss_242_universal_envelope_dispatch`)
#   6. Sibling revision & license pin (`/data/projects/fastmcp_rust`), zero unadmitted fastmcp deps,
#      semantic-plane & unsafe-prohibition guards, and secret-leak scan.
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

if [[ ! -d /data/projects/fastmcp_rust/.git ]]; then
  echo "[imp-fmcp-cognitive-001] UNAVAILABLE: missing pinned sibling /data/projects/fastmcp_rust" >&2
  exit 5
fi
SIBLING_COMMIT="$(git -C /data/projects/fastmcp_rust rev-parse HEAD)"
SIBLING_LICENSE_SHA="sha256:$(sha256sum /data/projects/fastmcp_rust/LICENSE | awk '{print $1}')"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/imp-fmcp-cognitive-001/run_${STAMP}"
mkdir -p "$OUT_DIR"
EVENTS_JSONL="$OUT_DIR/imp_fmcp_cognitive_001_events.jsonl"
: > "$EVENTS_JSONL"

ANCHOR_ROOT="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
TOTAL_RUST_TESTS=0
TOTAL_RUST_SUITES=0

record_event() {
  local test_id="$1" phase="$2" expected="$3" actual="$4" dur_ms="$5" log_path="$6" fail_id="$7" repro="$8"
  python3 - "$EVENTS_JSONL" "$test_id" "$phase" "$ANCHOR_ROOT" "$SIBLING_COMMIT" "$SIBLING_LICENSE_SHA" "$expected" "$actual" "$dur_ms" "$log_path" "$fail_id" "$repro" <<'PY'
import hashlib, json, os, pathlib, sys
jsonl, test_id, phase, anchor, sib_commit, sib_lic, expected, actual, dur_ms, log_path, fail_id, repro = sys.argv[1:13]
data = pathlib.Path(log_path).read_bytes()
digest = "sha256:" + hashlib.sha256(data).hexdigest()
rec = {
    "test_id": test_id,
    "phase": phase,
    "seed": "0xF3C00001",
    "schedule_id": "imp-fmcp-cognitive-001-deterministic-v1",
    "anchor_root": anchor,
    "authority_scope": "admission:IMP-FMCP-COGNITIVE-001:fss-mcp",
    "generations": {"sibling_project": "fastmcp_rust", "sibling_commit": sib_commit, "sibling_license": sib_lic},
    "expected_outcome": expected,
    "actual_outcome": actual,
    "duration_ms": int(dur_ms),
    "resource_vector": {"log_bytes": len(data), "network_calls": 0, "unsafe_blocks": 0},
    "artifact_hash": digest,
    "failure_identity": fail_id,
    "repro_cmd": repro,
}
with pathlib.Path(jsonl).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY
}

run_rust_stage() {
  local stage_id="$1" phase="$2" pkg="$3"
  shift 3
  local log_path="$OUT_DIR/${stage_id}.log"
  local t0 t1 dur_ms parsed passed suites
  echo "[imp-fmcp-cognitive-001] Stage ${stage_id} (${phase}): ${pkg} $*"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "${CARGO_CMD[@]}" test --locked -p "$pkg" "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))

  parsed="$(python3 - "$log_path" "$@" <<'PY'
import pathlib, re, sys
log_path = pathlib.Path(sys.argv[1])
argv = sys.argv[2:]
expected_targets = [argv[i + 1] for i, tok in enumerate(argv) if tok == "--test"]
text = log_path.read_text(encoding="utf-8", errors="replace")
passed_total = 0
suites_seen = 0
for line in text.splitlines():
    m = re.match(r"^test result: ok\. ([1-9]\d*) passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", line.strip())
    if m:
        passed_total += int(m.group(1))
        suites_seen += 1
if suites_seen != len(expected_targets) or passed_total == 0:
    raise SystemExit(f"expected {len(expected_targets)} clean suites with 0 failed/ignored/filtered, got suites={suites_seen} passed={passed_total}")
print(f"{passed_total} {suites_seen}")
PY
)"
  passed="${parsed%% *}"
  suites="${parsed##* }"
  TOTAL_RUST_TESTS=$((TOTAL_RUST_TESTS + passed))
  TOTAL_RUST_SUITES=$((TOTAL_RUST_SUITES + suites))
  record_event "$stage_id" "$phase" "passed:${suites}_suites" "passed:${passed}_tests_${suites}_suites" "$dur_ms" "$log_path" "none" \
    "cargo --offline test --locked -p ${pkg} $*"
}

# Stage 1: Static guards (zero unadmitted fastmcp workspace deps, unsafe prohibition, semantic planes)
t0="$(python3 -c 'import time; print(time.time_ns())')"
{
  python3 - "$ROOT" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for toml in sorted(root.glob("crates/*/Cargo.toml")):
    txt = toml.read_text(encoding="utf-8")
    for line in txt.splitlines():
        if line.strip().startswith("fastmcp"):
            raise SystemExit(f"unadmitted fastmcp crate dependency in {toml}: {line}")
print("[PASS] Zero unadmitted fastmcp crate entries across workspace Cargo.toml manifests")
PY
  python3 "$ROOT/scripts/unsafe_prohibition_checker.py"
  python3 "$ROOT/scripts/semantic_plane_checker.py"
} > "$OUT_DIR/fmcp-01-static-guards.log" 2>&1
t1="$(python3 -c 'import time; print(time.time_ns())')"
record_event "fmcp-01-static-guards" "dependency_and_plane_isolation" "passed" "passed" "$(( (t1 - t0) / 1000000 ))" \
  "$OUT_DIR/fmcp-01-static-guards.log" "none" "static guards"

# Stage 2: Transport qualification, request regions, CLI/MCP parity & live WP-180 conformance
run_rust_stage "fmcp-02-cli-mcp-registry-and-conformance" "registry_transport_and_live_mcp" "fss-cli" \
  --test imp_fmcp_cognitive_001_contract \
  --test fss_177_mcp_request_regions_contract \
  --test mcp_cli_contract \
  --test fss_177_180_mcp_control_plane_conformance \
  -- --test-threads=2

# Stage 3: Universal envelope dispatch parity across CLI/MCP/library
run_rust_stage "fmcp-03-universal-envelope-dispatch" "universal_dispatch_oracle" "fss-qual-sim" \
  --test fss_242_universal_envelope_dispatch

python3 "$ROOT/scripts/secret_leak_scan.py" "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/imp-fmcp-cognitive-001/summary_${STAMP}.json"
python3 - "$SUMMARY_PATH" "$OUT_DIR" "$EVENTS_JSONL" "$STAMP" "$ANCHOR_ROOT" "$SIBLING_COMMIT" "$SIBLING_LICENSE_SHA" "$TOTAL_RUST_TESTS" "$TOTAL_RUST_SUITES" <<'PY'
import hashlib, json, os, pathlib, sys
summary_path, out_dir, events_jsonl, stamp, anchor, sib_commit, sib_lic, total_tests, total_suites = sys.argv[1:10]
events = [json.loads(line) for line in pathlib.Path(events_jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
agg = hashlib.sha256("".join(e["artifact_hash"] for e in events).encode("utf-8")).hexdigest()
doc = {
    "importId": "IMP-FMCP-COGNITIVE-001",
    "beadId": "fss-x4a.27.43",
    "gateId": "GATE-115",
    "project": "fastmcp_rust",
    "owner": "fss-mcp",
    "mode": "owned_crate_after_admission (first-party pure-Rust implementation in crates/fss-cli/src/mcp_region.rs, crosswalk.rs, and bin/fss_mcp/*)",
    "status": "admitted_member_verified",
    "timestampUtc": stamp,
    "anchorRoot": anchor,
    "siblingCommit": sib_commit,
    "siblingLicenseSha256": sib_lic,
    "compiledRustTestsPassed": int(total_tests),
    "compiledRustSuitesPassed": int(total_suites),
    "stages": len(events),
    "bundleSha256": f"sha256:{agg}",
    "eventsJsonl": events_jsonl,
    "reproCmd": "bash scripts/e2e/imp_fmcp_cognitive_001_admission.sh",
    "noClaims": [
        "Does not activate unqualified remote/network MCP transports or claim GATE-115 aggregate readiness on its own."
    ],
}
tmp = pathlib.Path(summary_path + ".tmp")
tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with tmp.open("rb") as fh:
    os.fsync(fh.fileno())
os.replace(tmp, summary_path)
print(f"[imp-fmcp-cognitive-001] PASS: {total_tests} compiled Rust tests across {total_suites} suites + static guards; bundleSha256=sha256:{agg} -> {summary_path}")
PY
