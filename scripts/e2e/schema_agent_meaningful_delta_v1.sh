#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-AGENT-DELTA-001 (fss-x4a.30.36):
# MeaningfulDelta (`fss.agent_meaningful_delta.v1` / `.v2`) canonical binary wire (FSSAMD01),
# strict JSON v1/v2 codecs with KnowledgeCell/ContractBasis/EvidenceAnchor/SilenceCertificate,
# redaction non-leak proof, every-byte tamper refusal, non-coalescing stream compatibility
# enforcement, live fss-cli follow_cmd & fss-ipc control wiring, schema constitution ownership,
# semantic-plane compliance, and Asupersync concurrency guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_agent_meaningful_delta_v1.sh"

e2e_init "schema_agent_meaningful_delta_v1" "fss-x4a.30.36" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_agent_meaningful_delta_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_agent_meaningful_delta_v1_contract -- --nocapture
e2e_expect_exit "schema_agent_meaningful_delta_v1_contract" 0

e2e_step "fss_core_delta_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --lib delta::tests -- --nocapture
e2e_expect_exit "fss_core_delta_unit_suite" 0

e2e_step "schema_rows_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_rows_contract -- --nocapture
e2e_expect_exit "schema_rows_contract" 0

e2e_step "fss_ipc_wire_protocol_wiring" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-ipc --test ipc_wire_protocol -- --nocapture
e2e_expect_exit "fss_ipc_wire_protocol_wiring" 0

e2e_step "schema_constitution_delta_owner_check" -- \
  python3 -c '
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
report = json.loads(proc.stdout)
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
for sid, expected_name in [
    ("SCHEMA-AGENT-DELTA-001", "fss.agent_meaningful_delta.v1"),
    ("SCHEMA-AGENT-DELTA-002", "fss.agent_meaningful_delta.v2"),
    ("SCHEMA-AGENT-KNOWLEDGE-001", "fss.agent_knowledge_cell.v1"),
]:
    row = rows.get(sid)
    assert row is not None, f"{sid} missing from constitution"
    assert row["name"] == expected_name, f"{sid} name mismatch: {row}"
    assert row["status"] == "implemented", f"{sid} status expected implemented, got {row}"
    assert row["owner"] is not None, f"{sid} owner missing"
delta_findings = [
    f for f in report.get("findings", [])
    if any(k in json.dumps(f) for k in ("agent_meaningful_delta", "SCHEMA-AGENT-DELTA", "delta.rs", "delta/codec.rs", "agent_knowledge_cell", "SCHEMA-AGENT-KNOWLEDGE"))
]
assert not delta_findings, f"unexpected delta schema findings: {delta_findings}"
d1 = rows["SCHEMA-AGENT-DELTA-001"]["owner"]
d2 = rows["SCHEMA-AGENT-DELTA-002"]["owner"]
c1 = rows["SCHEMA-AGENT-KNOWLEDGE-001"]["owner"]
print("VERIFIED SCHEMA-AGENT-DELTA-001 ->", d1["crate"], d1["type"], d1["file"], d1["line"])
print("VERIFIED SCHEMA-AGENT-DELTA-002 ->", d2["crate"], d2["type"], d2["file"], d2["line"])
print("VERIFIED SCHEMA-AGENT-KNOWLEDGE-001 ->", c1["crate"], c1["type"], c1["file"], c1["line"])
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_delta_owner_check" 0

e2e_step "architecture_registry_consistency_delta_scope" -- \
  python3 -c '
import subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1]], capture_output=True, text=True)
combined = proc.stdout + "\n" + proc.stderr
if proc.returncode != 0:
    lines = [l.strip() for l in combined.splitlines() if "ERR-CONSISTENCY" in l or "ERROR" in l]
    non_hydration = [l for l in lines if "fss.hydration.native_h3_receipt.v1" not in l]
    assert not non_hydration, f"architecture consistency errors outside pre-existing upstream hydration row: {non_hydration}"
    print("PASS (delta scope clean; only pre-existing upstream fss.hydration.native_h3_receipt.v1 duplicate present)")
else:
    print(proc.stdout.strip())
' "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency_delta_scope" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
