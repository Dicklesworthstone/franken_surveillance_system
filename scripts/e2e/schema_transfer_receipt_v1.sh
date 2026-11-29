#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-TRANSFER-RECEIPT-001 (fss-x4a.30.19):
# TransferReceiptV1 (`fss.transfer_receipt.v1`) pure-Rust owner in fss-core, versioned
# checksummed binary wire (`FSSTRR01`), strict sorted-key canonical JSON covering all 23
# properties and all 18+14+18+7 enum states, Draft 2020-12 oracle validation, non-collapse
# lifecycle & root-last publication enforcement, replay distinction preservation & monotonic
# progression checks, live fss-object AtpLifecycleCoordinator + LifecycleReceipt producer bridge,
# schema constitution ownership upgrade (declared -> implemented), semantic-plane compliance, and
# Asupersync guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_transfer_receipt_v1.sh"

e2e_init "schema_transfer_receipt_v1" "fss-x4a.30.19" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_transfer_receipt_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_transfer_receipt_v1_contract -- --nocapture
e2e_expect_exit "schema_transfer_receipt_v1_contract" 0

e2e_step "schema_rows_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_rows_contract -- --nocapture
e2e_expect_exit "schema_rows_contract" 0

e2e_step "fss_object_atp_transfer_receipt_producer_bridge" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-object --test fss_126_transfer_receipt_journal_contract -- --nocapture
e2e_expect_exit "fss_object_atp_transfer_receipt_producer_bridge" 0

e2e_step "schema_constitution_transfer_receipt_owner_check" -- \
  python3 -c '
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
report = json.loads(proc.stdout)
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
row = rows.get("SCHEMA-TRANSFER-RECEIPT-001")
assert row is not None, "SCHEMA-TRANSFER-RECEIPT-001 missing from constitution"
assert row["name"] == "fss.transfer_receipt.v1", f"unexpected name: {row}"
assert row["status"] == "implemented", f"status expected implemented, got {row}"
assert row["owner"] is not None, "owner missing"
assert row["owner"]["crate"] == "fss-core", f"unexpected owner crate: {row}"
assert row["owner"]["type"] == "TransferReceiptV1", f"unexpected owner type: {row}"
tr_findings = [
    f for f in report.get("findings", [])
    if any(k in json.dumps(f) for k in ("transfer_receipt", "SCHEMA-TRANSFER-RECEIPT", "transfer_receipt.rs"))
]
assert not tr_findings, f"unexpected transfer_receipt schema findings: {tr_findings}"
o = row["owner"]
print("VERIFIED SCHEMA-TRANSFER-RECEIPT-001 ->", o["crate"], o["type"], o["file"], o["line"])
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_transfer_receipt_owner_check" 0

e2e_step "architecture_registry_consistency_transfer_receipt_scope" -- \
  python3 -c '
import subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1]], capture_output=True, text=True)
combined = proc.stdout + "\n" + proc.stderr
if proc.returncode != 0:
    lines = [l.strip() for l in combined.splitlines() if "ERR-CONSISTENCY" in l or "ERROR" in l]
    non_hydration = [l for l in lines if "fss.hydration.native_h3_receipt.v1" not in l]
    assert not non_hydration, f"architecture consistency errors outside pre-existing upstream hydration row: {non_hydration}"
    print("PASS (transfer_receipt scope clean; only pre-existing upstream fss.hydration.native_h3_receipt.v1 duplicate present)")
else:
    print(proc.stdout.strip())
' "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency_transfer_receipt_scope" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
