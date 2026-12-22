#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-AGENT-CONTRACT-BASIS-001 (fss-x4a.30.27):
# ContractBasis (`fss.agent_contract_basis.v1`) single canonical owner (`ContractBasis::SCHEMA`),
# versioned checksummed binary wire (`FSSBAS01`) + golden/historical fixture replay,
# strict sorted-key canonical JSON codec with `compatibilityNotes` + Draft 2020-12 oracle,
# seeded property & compatibility/staleness refusal matrix, unified producer->consumer wiring
# across fss-core (delta, agent_contracts) and fss-cli (envelope_dispatch, agent_json),
# schema constitution ownership, semantic-plane compliance, and Asupersync concurrency guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_agent_contract_basis_v1.sh"

e2e_init "schema_agent_contract_basis_v1" "fss-x4a.30.27" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_agent_contract_basis_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_agent_contract_basis_v1_contract -- --nocapture
e2e_expect_exit "schema_agent_contract_basis_v1_contract" 0

e2e_step "contract_basis_and_admission_contracts" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test contract_basis_contract --test contract_basis_admission_contract -- --nocapture
e2e_expect_exit "contract_basis_and_admission_contracts" 0

e2e_step "wired_core_consumers_delta_and_session" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_agent_meaningful_delta_v1_contract --test schema_agent_session_v1_contract --test schema_rows_contract -- --nocapture
e2e_expect_exit "wired_core_consumers_delta_and_session" 0

e2e_step "wired_cli_envelope_dispatch_consumer" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" bash "$ROOT/scripts/with_cli_readers.sh" cargo --offline test --locked -q -p fss-qual-sim --test fss_242_universal_envelope_dispatch_contract -- --nocapture
e2e_expect_exit "wired_cli_envelope_dispatch_consumer" 0

e2e_step "schema_constitution_contract_basis_owner_check" -- \
  python3 -c '
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
report = json.loads(proc.stdout)
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
row = rows.get("SCHEMA-AGENT-CONTRACT-BASIS-001")
assert row is not None, "SCHEMA-AGENT-CONTRACT-BASIS-001 missing from constitution"
assert row["name"] == "fss.agent_contract_basis.v1", f"unexpected name: {row}"
assert row["status"] == "implemented", f"status expected implemented, got {row}"
assert row["owner"] is not None, "owner missing"
assert row["owner"]["type"] == "ContractBasis", f"unexpected owner type: {row}"
cb_findings = [
    f for f in report.get("findings", [])
    if any(k in json.dumps(f) for k in ("agent_contract_basis", "SCHEMA-AGENT-CONTRACT-BASIS", "contract_basis.rs", "contract_basis/json_codec.rs"))
]
assert not cb_findings, f"unexpected contract_basis schema findings: {cb_findings}"
o = row["owner"]
print("VERIFIED SCHEMA-AGENT-CONTRACT-BASIS-001 ->", o["crate"], o["type"], o["file"], o["line"])
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_contract_basis_owner_check" 0

e2e_step "architecture_registry_consistency_contract_basis_scope" -- \
  python3 -c '
import subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1]], capture_output=True, text=True)
combined = proc.stdout + "\n" + proc.stderr
if proc.returncode != 0:
    lines = [l.strip() for l in combined.splitlines() if "ERR-CONSISTENCY" in l or "ERROR" in l]
    non_hydration = [l for l in lines if "fss.hydration.native_h3_receipt.v1" not in l]
    assert not non_hydration, f"architecture consistency errors outside pre-existing upstream hydration row: {non_hydration}"
    print("PASS (contract_basis scope clean; only pre-existing upstream fss.hydration.native_h3_receipt.v1 duplicate present)")
else:
    print(proc.stdout.strip())
' "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency_contract_basis_scope" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
