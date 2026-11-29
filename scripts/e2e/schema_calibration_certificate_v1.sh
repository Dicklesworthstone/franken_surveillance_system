#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-CALIBRATION-CERT-001 (fss-x4a.30.9):
# CalibrationCertificateV1 (`fss.calibration_certificate.v1`, `schemas/calibration_certificate.v1.json`)
# canonical binary wire (FSSCLC01) & JSON codec, every-byte tamper refusal, generation immutability
# & invalidation-creates-new-state transition enforcement, live CalibrationAuthority (FSS-091)
# multi-camera export bridge, schema registry constitution ownership, semantic-plane compliance,
# and Asupersync concurrency guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_calibration_certificate_v1.sh"

e2e_init "schema_calibration_certificate_v1" "fss-x4a.30.9" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_calibration_certificate_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_calibration_certificate_v1_contract -- --nocapture
e2e_expect_exit "schema_calibration_certificate_v1_contract" 0

e2e_step "schema_rows_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_rows_contract -- --nocapture
e2e_expect_exit "schema_rows_contract" 0

e2e_step "calibration_authority_live_export_bridge" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-reference --test fss_091_calibration_invalidators_rollback_contract -- \
  fss_091_exports_canonical_calibration_certificate_v1_and_enforces_invalidation_transitions --exact --nocapture
e2e_expect_exit "calibration_authority_live_export_bridge" 0

e2e_step "schema_constitution_and_owner_check" -- \
  python3 -c '
import json, subprocess, sys
out = subprocess.check_output([sys.executable, sys.argv[1], "--json"], text=True)
report = json.loads(out)
status_val = report["status"]
assert status_val == "passed", f"schema_validate status={status_val}"
err_count = report["errorCount"]
assert err_count == 0, f"schema_validate errorCount={err_count}"
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
row = rows.get("SCHEMA-CALIBRATION-CERT-001")
assert row is not None, "SCHEMA-CALIBRATION-CERT-001 missing from constitution"
status = row["status"]
assert status == "implemented", f"expected implemented, got {status}"
owner = row["owner"]
assert owner and owner["type"] == "CalibrationCertificateV1", f"unexpected owner: {owner}"
crate = owner["crate"]
otype = owner["type"]
ofile = owner["file"]
oline = owner["line"]
print(f"VERIFIED SCHEMA-CALIBRATION-CERT-001 implemented by {crate}::{otype} ({ofile}:{oline})")
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_and_owner_check" 0

e2e_step "architecture_registry_consistency" -- python3 "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
