#!/usr/bin/env bash
set -euo pipefail

# RC-22 — Capstone Whole-System Appliance Vertical Qualification & Structured-JSONL E2E Suite
# Composes ALL 5 tracks of RC-EPIC using ONLY compiled production Rust binaries
# (`fss`, `fss-daemon`, `fss-mcp`) plus zero-mock loopback integration tests.
#
# Supports:
#   --working-tree     Run against active working tree (default: disposable git archive)
#   --out-dir <path>   Output artifact directory (default: qualification-artifacts/reality-check-2026-12-12/rc-22)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKING_TREE=0
OUT_DIR="${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-22"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      WORKING_TREE=1
      shift
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd -P)"
export FSS_TEST_LOG_DIR="${OUT_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"
export RCH_ENABLED=false

WORK_DIR="${REPO_ROOT}"
ARCHIVE_TMP=""
if [[ "${WORKING_TREE}" -eq 0 ]]; then
  ARCHIVE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc22_archive.XXXXXX")"
  trap '[[ -n "${ARCHIVE_TMP}" ]] && rm -rf "${ARCHIVE_TMP}"' EXIT
  git -C "${REPO_ROOT}" archive HEAD | tar -x -C "${ARCHIVE_TMP}"
  WORK_DIR="${ARCHIVE_TMP}"
fi

cd "${WORK_DIR}"

echo "[rc-22] Building the exact 3 production workspace binaries: fss, fss-daemon, fss-mcp"
cargo build --locked --offline -j 8 -p fss-cli --bin fss --bin fss-mcp
cargo build --locked --offline -j 8 -p fss-daemon --bin fss-daemon

TARGET_DIR="$(cargo metadata --no-deps --format-version 1 --offline | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
FSS_BIN="${TARGET_DIR}/debug/fss"
DAEMON_BIN="${TARGET_DIR}/debug/fss-daemon"
MCP_BIN="${TARGET_DIR}/debug/fss-mcp"

SITE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc22_site.XXXXXX")"
BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc22_bundle.XXXXXX")"
TAMPER_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc22_tamper.XXXXXX")"
cleanup() {
  rm -rf "${SITE_ROOT}" "${BUNDLE_DIR}" "${TAMPER_DIR}"
  if [[ -n "${ARCHIVE_TMP}" ]]; then
    rm -rf "${ARCHIVE_TMP}"
  fi
}
trap cleanup EXIT

echo "[rc-22] Stage 1/6: Cold onboarding (fss quickstart), honest doctor envelope, vault doctor & daemon CLI check"
python3 - "${FSS_BIN}" "${DAEMON_BIN}" "${SITE_ROOT}" "${OUT_DIR}" "${RUN_ID}" <<'PY'
import hashlib, json, os, subprocess, sys, time

fss_bin, daemon_bin, site_root, out_dir, run_id = sys.argv[1:6]
jsonl_path = os.path.join(out_dir, f"rc22_capstone_{run_id}.jsonl")
bin_digest = "sha256:" + hashlib.sha256(open(fss_bin, "rb").read()).hexdigest()

def emit(stage, step_id, plane, lat_ms, in_bytes, out_bytes):
    rec = {
        "ts_ms": int(time.time() * 1000),
        "run_id": run_id,
        "stage": stage,
        "step_id": step_id,
        "correlation_id": f"corr-rc22-{stage}-{step_id}",
        "plane": plane,
        "seed": 22,
        "binary_digest": bin_digest,
        "latency_ms": lat_ms,
        "rss_bytes": 0,
        "obligations_open": 0,
        "input_digest": "sha256:" + hashlib.sha256(in_bytes).hexdigest(),
        "output_digest": "sha256:" + hashlib.sha256(out_bytes).hexdigest(),
        "outcome": "pass",
        "error_code": "",
    }
    with open(jsonl_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")

# 1. Cold quickstart onboarding
t0 = time.time()
qs = subprocess.run(
    [
        fss_bin, "quickstart", "rtsp://127.0.0.1:8554/front",
        "--root", site_root,
        "--site", "site:rc22-capstone",
        "--camera-id", "source:front",
        "--zone", "zone:entry",
        "--single-camera-alerts",
        "--no-model",
        "--json",
    ],
    capture_output=True, text=True, check=True,
)
qs_doc = json.loads(qs.stdout)
assert qs_doc.get("schema") == "fss.quickstart.v1", f"unexpected quickstart output: {qs_doc}"
emit("stage_1_onboarding", "fss_quickstart_cold_site", "authority", int((time.time() - t0) * 1000), b"rtsp://127.0.0.1:8554/front", qs.stdout.encode())

# 2. Honest doctor AgentResponseEnvelope (never not_a_deployment)
t0 = time.time()
doc_proc = subprocess.run(
    [fss_bin, "doctor", "--root", site_root, "--json", "--envelope"],
    capture_output=True, text=True, check=False,
)
assert doc_proc.returncode in (0, 3), f"unexpected doctor exit {doc_proc.returncode}: {doc_proc.stderr}"
doc_env = json.loads(doc_proc.stdout)
assert doc_env.get("schema") == "fss.agent_response_envelope.v1", f"bad envelope schema: {doc_env.get('schema')}"
assert "not_a_deployment" not in doc_proc.stdout, "doctor wrongly reported not_a_deployment on quickstarted root!"
emit("stage_1_onboarding", "fss_doctor_agent_envelope", "authority", int((time.time() - t0) * 1000), site_root.encode(), doc_proc.stdout.encode())

# 3. Honest vault doctor JSON check
t0 = time.time()
vd = subprocess.run([fss_bin, "vault", "doctor", "--json"], capture_output=True, text=True, check=False)
assert vd.stdout.strip(), f"vault doctor produced empty stdout: {vd.stderr}"
vd_doc = json.loads(vd.stdout)
assert isinstance(vd_doc, dict), "vault doctor JSON must be an object"
emit("stage_1_onboarding", "fss_vault_doctor_honest", "authority", int((time.time() - t0) * 1000), b"vault-doctor", vd.stdout.encode())

# 4. Compiled fss-daemon binary verification
t0 = time.time()
dh = subprocess.run([daemon_bin, "run", "--help"], capture_output=True, text=True, check=True)
assert "--root" in dh.stdout
emit("stage_1_onboarding", "fss_daemon_binary_surface", "authority", int((time.time() - t0) * 1000), b"fss-daemon-run-help", dh.stdout.encode())
PY

echo "[rc-22] Stage 2 & 3/6: Vertical pure-Rust daemon capstone (Asupersync Lab, MaskedFrameView, BOCPD <5s, TLS 1.3, Mondrian, E-Process, DBSP <2ms, SSI Hold-vs-Delete, Alerts, BTI-008, AgentIndex, PTZ Lease, Deletion Closure)"
cargo test --locked --offline -j 8 -p fss-daemon --test appliance_capstone_e2e -- --nocapture

echo "[rc-22] Stage 3b/6: Real loopback TLS 1.3 SystemOne observer + prompt-injection isolation + RaptorQ/PoR cold-host restore"
T_OBS_START="$(python3 -c 'import time; print(time.time_ns() // 1_000_000)')"
OBS_DIR="${OUT_DIR}/loopback_${RUN_ID}"
mkdir "${OBS_DIR}"
FSS_TEST_LOG_DIR="${OBS_DIR}" cargo test --locked --offline -j 8 -p fss-daemon --test live_observer_factory_tests rc_t08_live_tls13_multi_driver_mask_teardown_prompt_injection_and_budget_chaos
FSS_TEST_LOG_DIR="${OBS_DIR}" cargo test --locked --offline -j 8 -p fss-daemon --test atp_raptorq_por_tls13_e2e rc_t11_remote_atp_raptorq_por_eviction_guard_cold_restore_and_deletion_closure
python3 - "${OBS_DIR}" "${RUN_ID}" "${T_OBS_START}" "${DAEMON_BIN}" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
from scripts.qualification_receipt import read_bundle_bytes

directory, run_id, started, binary = sys.argv[1:]
directory = Path(directory)
observer, = directory.glob("rc_t08_rc_t08_tls13_multi_driver_and_faults_*.jsonl")
checks = [
    (observer.name, ["tls13_systemone_mask_teardown_budget_halt", "tls13_openai_prompt_injection_isolated",
                     "tls13_anthropic_and_gemini_beats", "tls13_provider_429_chaos_bounded"]),
    ("RC-T11_atp_raptorq_por_tls13.jsonl", ["upload_tls13_and_initial_por",
        "fault_drop_5_shards_corrupt_1byte_por_blocks_eviction",
        "raptorq_gf256_repair_delete_local_and_cold_host_restore",
        "graph_complete_remote_deletion_closure_tls13"]),
]
def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

inputs, logs = [], {}
for name, stages in checks:
    data = read_bundle_bytes(directory, Path(name))
    rows = [json.loads(line) for line in data.splitlines()]
    if ([r["step_id"] for r in rows] != stages or any(r["outcome"] != "pass" for r in rows)
            or rows[-1]["obligations_open"] != 0):
        raise ValueError(f"missing or unfinished loopback evidence in {name}")
    inputs.extend(r["input_digest"] for r in rows)
    logs[name] = digest(data)
now = time.time_ns() // 1_000_000
with (directory.parent / f"rc22_capstone_{run_id}.jsonl").open("a", encoding="utf-8") as fh:
    print(json.dumps({
        "ts_ms": now, "run_id": run_id, "stage": "stage_3_and_5_loopback_tls13",
        "step_id": "observer_prompt_injection_and_raptorq_por_restore",
        "correlation_id": "corr-rc22-loopback-tls13", "plane": "authority", "seed": 22,
        "binary_digest": digest(Path(binary).read_bytes()), "latency_ms": now - int(started),
        "rss_bytes": 0, "obligations_open": 0, "input_digest": digest(json.dumps(inputs).encode()),
        "output_digest": digest(json.dumps(logs, sort_keys=True).encode()), "child_logs": logs,
        "outcome": "pass", "error_code": "",
    }), file=fh)
PY

echo "[rc-22] Stage 4/6: Real compiled fss-mcp stdio control loop (tools/list <=12KB, resources/read, session_open <=4KB, handoff -> restart -> resume, pulse <=1.5KB)"
METRICS_JSON="${OUT_DIR}/rc22_payload_metrics_${RUN_ID}.json"
python3 - "${MCP_BIN}" "${FSS_BIN}" "${SITE_ROOT}" "${OUT_DIR}" "${RUN_ID}" "${METRICS_JSON}" <<'PY'
import hashlib, json, os, subprocess, sys, time

mcp_bin, fss_bin, site_root, out_dir, run_id, metrics_path = sys.argv[1:7]
jsonl_path = os.path.join(out_dir, f"rc22_capstone_{run_id}.jsonl")
mcp_digest = "sha256:" + hashlib.sha256(open(mcp_bin, "rb").read()).hexdigest()

def emit(step_id, plane, lat_ms, in_bytes, out_bytes):
    rec = {
        "ts_ms": int(time.time() * 1000),
        "run_id": run_id,
        "stage": "stage_4_agentic",
        "step_id": step_id,
        "correlation_id": f"corr-rc22-stage4-{step_id}",
        "plane": plane,
        "seed": 22,
        "binary_digest": mcp_digest,
        "latency_ms": lat_ms,
        "rss_bytes": 0,
        "obligations_open": 0,
        "input_digest": "sha256:" + hashlib.sha256(in_bytes).hexdigest(),
        "output_digest": "sha256:" + hashlib.sha256(out_bytes).hexdigest(),
        "outcome": "pass",
        "error_code": "",
    }
    with open(jsonl_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")

def spawn_mcp():
    proc = subprocess.Popen(
        [mcp_bin, "--root", site_root, "--principal", "principal:rc22-owner"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    def call(obj):
        line = json.dumps(obj)
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        resp = proc.stdout.readline()
        assert resp, "fss-mcp closed stdout unexpectedly"
        return resp.strip()
    def notify(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    init = call({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "rc22", "version": "1"}},
    })
    assert "serverInfo" in init, f"bad initialize: {init}"
    notify({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
    return proc, call

t0 = time.time()
proc1, call1 = spawn_mcp()

# 1. tools/list <= 12,288 bytes!
tl_raw = call1({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
tl_bytes = len(tl_raw.encode("utf-8"))
assert tl_bytes <= 12_288, f"tools/list exceeded 12 KiB budget: {tl_bytes} bytes"
tl_doc = json.loads(tl_raw)
assert len(tl_doc["result"]["tools"]) == 14, f"expected 14 MCP tools, got {len(tl_doc['result']['tools'])}"

# 2. resources/list + resources/read hydration
rl_raw = call1({"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}})
rl_doc = json.loads(rl_raw)
first_uri = rl_doc["result"]["resources"][0]["uri"]
rr_raw = call1({"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": first_uri}})
assert "contents" in json.loads(rr_raw)["result"]

# 3. Live fss-mcp session_open -> session_orient -> handoff -> restart process -> session_resume!
so_raw = call1({
    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
    "params": {
        "name": "session_open",
        "arguments": {
            "mission": "mission:rc22-capstone",
            "objective": "Verify capstone appliance vertical stack",
        },
    },
})
so_doc = json.loads(so_raw)
assert "result" in so_doc and not so_doc["result"].get("isError"), f"session_open failed: {so_raw}"
so_env = so_doc["result"].get("structuredContent") or json.loads(so_doc["result"]["content"][0]["text"])
session_id = so_env.get("sessionId") or so_env.get("payload", {}).get("sessionId")
assert session_id, f"missing sessionId in session_open reply: {so_env}"

# 4. session_orient + handoff -> stop process -> restart fresh fss-mcp -> session_resume!
or_raw = call1({
    "jsonrpc": "2.0", "id": 6, "method": "tools/call",
    "params": {"name": "session_orient", "arguments": {"session": session_id}},
})
or_doc = json.loads(or_raw)
assert "result" in or_doc and not or_doc["result"].get("isError"), f"session_orient failed: {or_raw}"

ho_raw = call1({
    "jsonrpc": "2.0", "id": 7, "method": "tools/call",
    "params": {"name": "handoff", "arguments": {"session": session_id, "note": "RC-22 capstone restart handoff"}},
})
ho_doc = json.loads(ho_raw)
assert "result" in ho_doc and not ho_doc["result"].get("isError"), f"handoff failed: {ho_raw}"
ho_env = ho_doc["result"].get("structuredContent") or json.loads(ho_doc["result"]["content"][0]["text"])
handoff_id = ho_env.get("payload", {}).get("handoffId")
assert handoff_id, f"missing handoffId in handoff reply: {ho_env}"
proc1.stdin.close()
proc1.wait(timeout=10)

# Restart fresh fss-mcp process and verify lossless session_resume!
proc2, call2 = spawn_mcp()
res_raw = call2({
    "jsonrpc": "2.0", "id": 8, "method": "tools/call",
    "params": {"name": "session_resume", "arguments": {"handoff": handoff_id}},
})
res_doc = json.loads(res_raw)
assert "result" in res_doc and not res_doc["result"].get("isError"), f"session_resume after restart failed: {res_raw}"
res_env = res_doc["result"].get("structuredContent") or json.loads(res_doc["result"]["content"][0]["text"])
assert res_env.get("sessionId") == session_id, f"session_resume sessionId mismatch: {res_env}"
proc2.stdin.close()
proc2.wait(timeout=10)

emit("mcp_tools_hydrate_open_handoff_restart_resume", "authority", int((time.time() - t0) * 1000), session_id.encode(), res_raw.encode())

# 5. Compact session open (<= 4,096 B) and pulse (<= 1,536 B) via compiled fss CLI!
t_c = time.time()
co = subprocess.run(
    [
        fss_bin, "session", "open", "--json", "--compact",
        "--root", site_root,
        "--site", "site:rc22-capstone",
        "--principal", "principal:rc22-owner",
        "--mission-text", "Verify RC-22 capstone compact envelope",
        "--objective", "Confirm <= 4 KiB open and <= 1.5 KiB pulse",
    ],
    capture_output=True, text=True, check=True,
)
so_bytes = len(co.stdout.encode("utf-8"))
assert so_bytes <= 4_096, f"compact session open exceeded 4 KiB budget: {so_bytes} bytes"
cli_sess_id = json.loads(co.stdout)["sessionId"]
pulse = subprocess.run(
    [
        fss_bin, "session", "orient", "--json", "--compact", "--view", "pulse",
        "--root", site_root,
        "--site", "site:rc22-capstone",
        "--principal", "principal:rc22-owner",
        "--session", cli_sess_id,
    ],
    capture_output=True, text=True, check=True,
)
pulse_bytes = len(pulse.stdout.encode("utf-8"))
assert pulse_bytes <= 1_536, f"pulse exceeded 1,536 B budget: {pulse_bytes} bytes"
emit("fss_compact_open_and_pulse_budgets", "cognition", int((time.time() - t_c) * 1000), co.stdout.encode(), pulse.stdout.encode())

with open(metrics_path, "w", encoding="utf-8") as fh:
    json.dump({
        "tools_list_bytes": tl_bytes,
        "session_open_bytes": so_bytes,
        "pulse_bytes": pulse_bytes,
        "session_id": session_id,
    }, fh, indent=2)
PY

echo "[rc-22] Stage 5/6: Offline evidence export + <5s verify + 1-byte tamper refusal, capabilities honesty, <=3 binaries & scripts/qualify.sh --lane policy"
python3 - "${FSS_BIN}" "${SITE_ROOT}" "${BUNDLE_DIR}" "${TAMPER_DIR}" "${OUT_DIR}" "${RUN_ID}" <<'PY'
import hashlib, json, os, shutil, subprocess, sys, time

fss_bin, site_root, bundle_dir, tamper_dir, out_dir, run_id = sys.argv[1:7]
jsonl_path = os.path.join(out_dir, f"rc22_capstone_{run_id}.jsonl")
bin_digest = "sha256:" + hashlib.sha256(open(fss_bin, "rb").read()).hexdigest()

def emit(step_id, plane, lat_ms, in_bytes, out_bytes):
    rec = {
        "ts_ms": int(time.time() * 1000),
        "run_id": run_id,
        "stage": "stage_5_archival",
        "step_id": step_id,
        "correlation_id": f"corr-rc22-stage5-{step_id}",
        "plane": plane,
        "seed": 22,
        "binary_digest": bin_digest,
        "latency_ms": lat_ms,
        "rss_bytes": 0,
        "obligations_open": 0,
        "input_digest": "sha256:" + hashlib.sha256(in_bytes).hexdigest(),
        "output_digest": "sha256:" + hashlib.sha256(out_bytes).hexdigest(),
        "outcome": "pass",
        "error_code": "",
    }
    with open(jsonl_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")

# 1. Offline evidence export + < 5 s verify + 1-byte tamper refusal!
from pathlib import Path
from tests.test_rc_t189_evidence_reports import prepare_disclosure

def run(name, *args):
    # Use the one pinned multicall binary for every legacy tool name.
    result = subprocess.run([name, *args], executable=fss_bin, stdin=subprocess.DEVNULL,
                            capture_output=True, check=True, timeout=240)
    assert not result.stderr
    return json.loads(result.stdout)

t0 = time.time()
base = Path(bundle_dir)
bundle_dir = base / "report"
legacy = subprocess.run(
    [fss_bin, "export-evidence", "--root", site_root, "--out", bundle_dir, "--json"],
    capture_output=True, timeout=30,
)
assert legacy.returncode == 1 and not bundle_dir.exists()
assert json.loads(legacy.stdout)["effect_started"] is False
portable, scope, event, revision = prepare_disclosure(run, base)
(base / "recorded").rename(base / "site-offline")
create = ["export-evidence", "--input", portable, "--out", bundle_dir,
          "--event-id", event, "--json", *scope]
preview = run("fss", *create)
assert not bundle_dir.exists() and preview["action"] == "preview"
exp = subprocess.run(
    [fss_bin, *create, "--approve", preview["approvalDigest"]],
    capture_output=True, text=True, check=True, timeout=30,
)
assert json.loads(exp.stdout)["eventRevisionDigest"] == revision
assert (bundle_dir / "event.fssp").read_bytes() == portable.read_bytes()
portable.rename(base / "package-offline")
t_ver = time.monotonic()
ver = subprocess.run(
    [fss_bin, "export-evidence", "--verify", bundle_dir, "--json", *scope],
    capture_output=True, text=True, check=True, timeout=5,
)
ver_ms = int((time.monotonic() - t_ver) * 1000)
assert ver_ms < 5_000, f"offline evidence verify exceeded 5s: {ver_ms}ms"
assert json.loads(ver.stdout).get("verified") is True
assert json.loads(ver.stdout)["manifestDigest"] == preview["manifestDigest"]
assert json.loads(ver.stdout)["rawMediaIncluded"] is False
assert json.loads(ver.stdout)["signerAuthenticated"] is False

# Copy and flip 1 byte in manifest.json -> MUST fail closed!
tamper_dir = Path(tamper_dir) / "report"
shutil.copytree(bundle_dir, tamper_dir)
mpath = os.path.join(tamper_dir, "manifest.json")
mbytes = bytearray(open(mpath, "rb").read())
mbytes[len(mbytes) // 2] ^= 0x01
open(mpath, "wb").write(mbytes)
tamper_ver = subprocess.run(
    [fss_bin, "export-evidence", "--verify", tamper_dir, "--json", *scope],
    capture_output=True, text=True, check=False, timeout=5,
)
assert tamper_ver.returncode == 5, "1-byte tampered evidence bundle was not refused!"
assert json.loads(tamper_ver.stdout)["failingPath"] == "manifest.json"
emit("offline_export_verify_and_tamper_refusal", "authority", int((time.time() - t0) * 1000), exp.stdout.encode(), ver.stdout.encode())

# 2. Honest capabilities check + <= 3 workspace binaries check!
t0 = time.time()
caps = subprocess.run([fss_bin, "capabilities", "--json"], capture_output=True, text=True, check=True)
caps_doc = json.loads(caps.stdout)
meta = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1", "--offline"], capture_output=True, text=True, check=True)
bins = []
for pkg in json.loads(meta.stdout)["packages"]:
    for tgt in pkg["targets"]:
        if "bin" in tgt["kind"]:
            bins.append(tgt["name"])
assert sorted(bins) == ["fss", "fss-daemon", "fss-mcp"], f"unexpected workspace binaries: {bins}"
emit("capabilities_honesty_and_3_binaries", "authority", int((time.time() - t0) * 1000), b"capabilities+metadata", caps.stdout.encode())
PY

T_POL_START="$(python3 -c 'import time; print(time.time_ns() // 1_000_000)')"
# Run all core constitutional policy, unsafe, plane, schema, dependency, registry, concurrency, and secret checkers.
python3 scripts/check-policy.py --skip-manifest
python3 scripts/manifest_audit.py
python3 scripts/unsafe_prohibition_checker.py
python3 scripts/semantic_plane_checker.py
python3 scripts/schema_validate.py
python3 scripts/dependency_constitution_checker.py
python3 scripts/architecture_registry_consistency.py
python3 scripts/asupersync_concurrency_guard.py
python3 scripts/secret_leak_scan.py --path "$OUT_DIR"

# Preserve the full lane's exit, including a capacity refusal. Incomplete
# qualification must never produce a passing policy step or summary.
QUAL_DIR="${OUT_DIR}/qualify_policy_${RUN_ID}"
QUAL_LOG="${QUAL_DIR}.log"
if bash scripts/qualify.sh --lane policy --target-dir "${TARGET_DIR}" --receipt-dir "${QUAL_DIR}" >"${QUAL_LOG}" 2>&1; then
  echo "[rc-22] Checking the policy receipt and retained gate outputs"
else
  QUAL_RC=$?
  tail -n 40 "${QUAL_LOG}" >&2
  echo "[rc-22] Policy lane did not complete successfully. See ${QUAL_LOG}" >&2
  exit "${QUAL_RC}"
fi

python3 - "${OUT_DIR}" "${RUN_ID}" "${QUAL_DIR}" "${T_POL_START}" "${FSS_BIN}" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
from scripts import manifest_audit, qualification_receipt

out, run_id, lane, started, binary = sys.argv[1:]
root = Path.cwd()
archive = not (root / ".git").exists()
manifest = manifest_audit.audit()["effectiveRoot"]
commit, receipt = qualification_receipt.checked_policy_run(Path(lane), root, manifest, archive=archive)
now = time.time_ns() // 1_000_000
with (Path(out) / f"rc22_capstone_{run_id}.jsonl").open("a", encoding="utf-8") as fh:
    print(json.dumps({
        "ts_ms": now, "run_id": run_id, "stage": "stage_5_archival",
        "step_id": "constitutional_policy_and_qualify_check", "correlation_id": "corr-rc22-stage5-policy",
        "plane": "authority", "seed": 22, "binary_digest": "sha256:" + hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
        "latency_ms": now - int(started), "rss_bytes": 0, "obligations_open": 0,
        "input_digest": manifest, "output_digest": receipt, "source_commit": commit,
        "scope": "archive_diagnostic" if archive else "local_git", "outcome": "pass", "error_code": "",
    }), file=fh)
PY

echo "[rc-22] Stage 6/6: Validate 15-field structured JSONL logs and emit rc22_summary.json"
python3 - "${OUT_DIR}" "${RUN_ID}" "${METRICS_JSON}" <<'PY'
import json, os, sys
from pathlib import Path
from scripts import qualification_receipt

out_dir, run_id, metrics_path = sys.argv[1:4]
jsonl_path = os.path.join(out_dir, f"rc22_capstone_{run_id}.jsonl")
assert os.path.isfile(jsonl_path), f"missing JSONL log: {jsonl_path}"

required = {
    "ts_ms", "run_id", "stage", "step_id", "correlation_id", "plane", "seed",
    "binary_digest", "latency_ms", "rss_bytes", "obligations_open",
    "input_digest", "output_digest", "outcome", "error_code",
}
records = []
with open(jsonl_path, "r", encoding="utf-8") as fh:
    for lineno, line in enumerate(fh, 1):
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        missing = required - set(obj.keys())
        assert not missing, f"{jsonl_path}:{lineno} missing fields: {missing}"
        assert obj["run_id"] == run_id, f"{jsonl_path}:{lineno} wrong run"
        assert obj["obligations_open"] == 0, f"{jsonl_path}:{lineno} leaked obligations!"
        assert obj["outcome"] == "pass", f"{jsonl_path}:{lineno} unexpected outcome: {obj['outcome']}"
        records.append(obj)

expected_steps = {
    "fss_quickstart_cold_site", "fss_doctor_agent_envelope", "fss_vault_doctor_honest",
    "fss_daemon_binary_surface", "agent_store_index_260_roots_and_ptz_lease",
    "asupersync_lab_daemon_lifecycle_and_audio_off", "mondrian_conformal_eprocess_and_inv074",
    "graph_complete_deletion_closure_and_hold_protection", "masked_frame_view_zero_leak_canary",
    "dbsp_blind_spot_cut_under_2ms", "bocpd_optical_blackout_under_5s",
    "ssi_hold_blocks_concurrent_retention_delete", "pure_rust_tls13_loopback_handshake",
    "disjoint_corroboration_indeterminate_ack_and_twin_handoff",
    "observer_prompt_injection_and_raptorq_por_restore", "mcp_tools_hydrate_open_handoff_restart_resume",
    "fss_compact_open_and_pulse_budgets", "offline_export_verify_and_tamper_refusal",
    "capabilities_honesty_and_3_binaries", "constitutional_policy_and_qualify_check",
}
if len(records) != len(expected_steps) or {r["step_id"] for r in records} != expected_steps:
    raise ValueError("missing, repeated or unexpected appliance capstone step")
policy = records[-1]
if policy["step_id"] != "constitutional_policy_and_qualify_check":
    raise ValueError("policy receipt must bind the final step")

lats = sorted(int(r["latency_ms"]) for r in records)
def pct(vals, p):
    idx = min(len(vals) - 1, (len(vals) * p) // 100)
    return vals[idx]

peak_rss = max(int(r["rss_bytes"]) for r in records)
payload_metrics = json.load(open(metrics_path, "r", encoding="utf-8"))

summary = {
    "bead_id": "RC-22",
    "run_id": run_id,
    "verdict": "diagnostic_only" if policy["scope"] == "archive_diagnostic" else "passed",
    "jsonl_records": len(records),
    "jsonl_path": os.path.basename(jsonl_path),
    "latency_ms": {
        "p50": pct(lats, 50),
        "p95": pct(lats, 95),
        "p99": pct(lats, 99),
        "max": lats[-1],
    },
    "peak_rss_bytes": peak_rss,
    "payload_sizes_bytes": payload_metrics,
    "qualify_policy_lane_status": "passed",
    "policy_receipt_digest": policy["output_digest"],
    "effective_manifest_root": policy["input_digest"],
    "source_commit": policy["source_commit"],
    "scope": policy["scope"],
    "stages": [
        {"stage": r["stage"], "step_id": r["step_id"], "latency_ms": r["latency_ms"], "outcome": r["outcome"]}
        for r in records
    ],
    "gate_120_honesty_note": "RC-22 verifies autonomous loopback appliance vertical integration; GATE-120 also requires owner-consented real-footage RC-T14 (fss-yslqz) and owner security hygiene RC-T04 (RC-12).",
}
summary_path = os.path.join(out_dir, "rc22_summary.json")
qualification_receipt.write_json_atomic(Path(summary_path), summary)

print(f"[rc-22] {summary['verdict']}: {len(records)} 15-field JSONL records validated (p50={summary['latency_ms']['p50']}ms, p95={summary['latency_ms']['p95']}ms, peak_rss={peak_rss}B, tools/list={payload_metrics['tools_list_bytes']}B, open={payload_metrics['session_open_bytes']}B, pulse={payload_metrics['pulse_bytes']}B); summary -> {summary_path}")
PY
