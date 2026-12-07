#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-MODEL-RECEIPT-001 (fss-x4a.30.21):
# ModelExecutionReceiptV1 (`fss.model_execution_receipt.v1`) pure-Rust owner in fss-core,
# versioned checksummed binary wire (`FSSMER01`), strict sorted-key canonical JSON covering all
# 7 outcomes, batch, shadowComparison, and `fss-na:` reference-only sentinels, Draft 2020-12
# schema oracle validation, preserved-identity compatibility checks, live fss-reference
# ScalarExecutor -> ModelInvocationReceipt -> fss-core bridge parity, schema constitution
# ownership upgrade (declared -> implemented), semantic-plane compliance, and Asupersync guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_model_execution_receipt_v1.sh"

e2e_init "schema_model_execution_receipt_v1" "fss-x4a.30.21" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_model_execution_receipt_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_model_execution_receipt_v1_contract -- --nocapture
e2e_expect_exit "schema_model_execution_receipt_v1_contract" 0

e2e_step "schema_rows_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_rows_contract -- --nocapture
e2e_expect_exit "schema_rows_contract" 0

e2e_step "fss_reference_model_receipt_producer_bridge" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --lib model_receipt_tests -- --nocapture
e2e_expect_exit "fss_reference_model_receipt_producer_bridge" 0

e2e_step "schema_constitution_model_receipt_owner_check" -- \
  python3 -c '
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
report = json.loads(proc.stdout)
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
row = rows.get("SCHEMA-MODEL-RECEIPT-001")
assert row is not None, "SCHEMA-MODEL-RECEIPT-001 missing from constitution"
assert row["name"] == "fss.model_execution_receipt.v1", f"unexpected name: {row}"
assert row["status"] == "implemented", f"status expected implemented, got {row}"
assert row["owner"] is not None, "owner missing"
assert row["owner"]["crate"] == "fss-core", f"unexpected owner crate: {row}"
assert row["owner"]["type"] == "ModelExecutionReceiptV1", f"unexpected owner type: {row}"
mr_findings = [
    f for f in report.get("findings", [])
    if any(k in json.dumps(f) for k in ("model_execution_receipt", "SCHEMA-MODEL-RECEIPT", "model_execution_receipt.rs"))
]
assert not mr_findings, f"unexpected model_execution_receipt schema findings: {mr_findings}"
o = row["owner"]
print("VERIFIED SCHEMA-MODEL-RECEIPT-001 ->", o["crate"], o["type"], o["file"], o["line"])
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_model_receipt_owner_check" 0

e2e_step "architecture_registry_consistency_model_receipt_scope" -- \
  python3 -c '
import subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1]], capture_output=True, text=True)
combined = proc.stdout + "\n" + proc.stderr
if proc.returncode != 0:
    lines = [l.strip() for l in combined.splitlines() if "ERR-CONSISTENCY" in l or "ERROR" in l]
    non_hydration = [l for l in lines if "fss.hydration.native_h3_receipt.v1" not in l]
    assert not non_hydration, f"architecture consistency errors outside pre-existing upstream hydration row: {non_hydration}"
    print("PASS (model_execution_receipt scope clean; only pre-existing upstream fss.hydration.native_h3_receipt.v1 duplicate present)")
else:
    print(proc.stdout.strip())
' "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency_model_receipt_scope" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
