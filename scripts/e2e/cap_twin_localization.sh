#!/usr/bin/env bash
# scripts/e2e/cap_twin_localization.sh
# End-to-end verification for CAP- TWIN localization contract suite (fss-2h5zq.68 / fss-2h5zq.69).
# Strictly conforms to the CAP- E2E harness specification and scripts/e2e/lib.sh.
#
# Verifies:
# - Committed twin localization inputs (brown_luma_q100.jpg, brown_luma_qfix.jpg,
#   and brown_luma_96x96.gray) match their pinned SHA-256 digests.
# - Full Rust recorded_twin_localization_contract suite via e2e_cargo_test with per-case
#   CAPLOG records covering raw q100 differential (7e31c6e1... raw rectified hash, max diff <= 2,
#   PSNR >= 55 dB, pose within tolerance), qfix observation, pinhole rotated q100, custody/basis
#   tamper refusals, reference-exposure laundering refusal, budget/cancel refusals, atlas archive
#   round-trip, determinism, and truth guard.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_twin_localization.sh"
e2e_init "cap_twin_localization" "fss-2h5zq.69" "$@"

TWIN_MEDIA_DIR="${FSS_E2E_TWIN_MEDIA_DIR:-${_E2E_REPO_ROOT}/tests/fixtures/media/jpeg}"
TWIN_GRAY_PATH="${FSS_E2E_TWIN_GRAY_PATH:-${_E2E_REPO_ROOT}/crates/fss-twin/tests/fixtures/brown_luma_96x96.gray}"

verify_twin_fixtures() {
    python3 -B - "$TWIN_MEDIA_DIR" "$TWIN_GRAY_PATH" <<'PY'
import hashlib
import json
import os
import sys

media_dir, gray_path = sys.argv[1], sys.argv[2]
expected = [
    (
        "brown_luma_q100.jpg",
        os.path.join(media_dir, "brown_luma_q100.jpg"),
        "166478bb3ad4f1aa373b244194bafed96ccd68984dd046c371924c2563a5125a",
    ),
    (
        "brown_luma_qfix.jpg",
        os.path.join(media_dir, "brown_luma_qfix.jpg"),
        "b7b76884676a817d9d4a0a5b3b50c90278d2bce5d49c2d8ef5a6a75e5dc0e812",
    ),
    (
        "brown_luma_96x96.gray",
        gray_path,
        "5843ec0250942b9ca4ec0fe68ce80289aa60eaa5d796c6c388a71a59f0438538",
    ),
]

checked = []
for label, path, exp_sha in expected:
    if not os.path.isfile(path):
        sys.stderr.write(f"missing twin localization fixture: {label} ({path})\n")
        sys.exit(1)
    with open(path, "rb") as fh:
        data = fh.read()
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != exp_sha:
        sys.stderr.write(
            f"sha256 mismatch for {label}: expected {exp_sha}, got {actual_sha}\n"
        )
        sys.exit(1)
    checked.append({"name": label, "sha256": actual_sha, "size": len(data)})

print(json.dumps({"verified_count": len(checked), "fixtures": checked}, sort_keys=True))
PY
}

e2e_step "twin_fixture_verify" -- verify_twin_fixtures
e2e_expect_exit "twin_fixture_verify" 0

_CAP_TWIN_ROSTER=(
    twin_raw_brown_luma_q100
    twin_raw_brown_luma_qfix
    twin_pinhole_rotated_q100
    twin_refusal_custody_and_basis_tamper
    twin_refusal_exposure_grid_domain_calibration
    twin_refusal_budget_and_cancel
    twin_archive_roundtrip_and_determinism
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_TWIN_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "recorded_twin_localization_contract"
e2e_summary
