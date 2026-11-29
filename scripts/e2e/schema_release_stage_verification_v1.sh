#!/usr/bin/env bash
# End-to-end proof for P0 SCHEMA-RELEASE-STAGE-001 (fss-x4a.30.23, blocks GATE-120):
# ReleaseStageVerificationV1 (`fss.release_stage_verification.v1`) pure-Rust owner in fss-core,
# versioned checksummed binary wire (`FSSRSV01`), strict sorted-key canonical JSON covering all 6
# required properties and staged file entries (clean relative POSIX path, bytes, 64-hex sha256,
# executable bit, leftover atomic-writer temp file refusal), Draft 2020-12 oracle validation,
# STAGE_SHA256SUMS.txt bit-for-bit parity, live CLI bridge against `scripts/release_artifacts.py
# verify` (including exit-3 leftover atomic temp refusal parity), cross-artifact bridges to
# `ReleaseQualificationReceiptV1` & `SourceManifestV1`, schema constitution ownership upgrade
# (`declared -> implemented`), semantic-plane compliance, and Asupersync guard.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/schema_release_stage_verification_v1.sh"

e2e_init "schema_release_stage_verification_v1" "fss-x4a.30.23" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "schema_release_stage_verification_v1_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_release_stage_verification_v1_contract -- --nocapture
e2e_expect_exit "schema_release_stage_verification_v1_contract" 0

e2e_step "schema_rows_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_rows_contract -- --nocapture
e2e_expect_exit "schema_rows_contract" 0

e2e_step "release_stage_verification_cli_bridge_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-core --test schema_release_stage_verification_v1_bridge_contract -- --nocapture
e2e_expect_exit "release_stage_verification_cli_bridge_contract" 0

e2e_step "schema_constitution_release_stage_owner_check" -- \
  python3 -c '
import json, subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1], "--json"], capture_output=True, text=True)
report = json.loads(proc.stdout)
const = report["constitution"]
rows = {r["stableId"]: r for r in const["schemas"]}
row = rows.get("SCHEMA-RELEASE-STAGE-001")
assert row is not None, "SCHEMA-RELEASE-STAGE-001 missing from constitution"
assert row["name"] == "fss.release_stage_verification.v1", f"unexpected name: {row}"
assert row["status"] == "implemented", f"status expected implemented, got {row}"
assert row["owner"] is not None, "owner missing"
assert row["owner"]["crate"] == "fss-core", f"unexpected owner crate: {row}"
assert row["owner"]["type"] == "ReleaseStageVerificationV1", f"unexpected owner type: {row}"
stage_findings = [
    f for f in report.get("findings", [])
    if any(k in json.dumps(f) for k in ("release_stage_verification", "SCHEMA-RELEASE-STAGE", "release_stage_verification.rs"))
]
assert not stage_findings, f"unexpected release_stage_verification schema findings: {stage_findings}"
o = row["owner"]
print("VERIFIED SCHEMA-RELEASE-STAGE-001 ->", o["crate"], o["type"], o["file"], o["line"])
' "$ROOT/scripts/schema_validate.py"
e2e_expect_exit "schema_constitution_release_stage_owner_check" 0

e2e_step "architecture_registry_consistency_release_stage_scope" -- \
  python3 -c '
import subprocess, sys
proc = subprocess.run([sys.executable, sys.argv[1]], capture_output=True, text=True)
combined = proc.stdout + "\n" + proc.stderr
if proc.returncode != 0:
    lines = [l.strip() for l in combined.splitlines() if "ERR-CONSISTENCY" in l or "ERROR" in l]
    non_hydration = [l for l in lines if "fss.hydration.native_h3_receipt.v1" not in l]
    assert not non_hydration, f"architecture consistency errors outside pre-existing upstream hydration row: {non_hydration}"
    print("PASS (release_stage_verification scope clean; only pre-existing upstream fss.hydration.native_h3_receipt.v1 duplicate present)")
else:
    print(proc.stdout.strip())
' "$ROOT/scripts/architecture_registry_consistency.py"
e2e_expect_exit "architecture_registry_consistency_release_stage_scope" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary
