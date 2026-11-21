#!/usr/bin/env bash
# CAP- LAB private-module removal guard + matrix parity e2e (fss-2h5zq.14):
# 1. Verify crates/fss-cli/src/bin/fss-lab contains none of the deleted private
#    module files (digest.rs, ledger.rs, spool.rs, effects.rs) and none of the
#    nine forbidden private-stack patterns.
# 2. Resolve fss-lab via e2e_bin, run `fss-lab matrix` twice into fresh roots,
#    and assert both stdout SHA-256 digests equal the stored baseline from
#    fss-2h5zq.12 (lab_matrix_baseline_sha256).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_no_private_stack.sh"
e2e_init "lab_no_private_stack" "fss-2h5zq.14" "$@"

# Stored baseline from fss-2h5zq.12 (cap_lab_real_crates.sh, run_0001.log).
LAB_MATRIX_BASELINE_SHA256="3ad84fceedd12f5bbfc88ea16bf4574ad93cce299092f689d0f2bd3afe3beac8"

LAB_SRC_DIR="${_E2E_REPO_ROOT}/crates/fss-cli/src/bin/fss-lab"

FORBIDDEN_FILES=(
    "digest.rs"
    "ledger.rs"
    "spool.rs"
    "effects.rs"
)

FORBIDDEN_PATTERNS=(
    "sha256_k0|0x428a2f98"
    "fn_compress|fn compress"
    "mod_digest|mod digest"
    "mod_ledger|mod ledger"
    "mod_spool|mod spool"
    "mod_effects|mod effects"
    "struct_evidence_ledger|struct EvidenceLedger"
    "struct_source_spool|struct SourceSpool"
    "struct_effect_coordinator|struct EffectCoordinator"
)

if [[ "$_E2E_LIST" -eq 1 ]]; then
    for fname in "${FORBIDDEN_FILES[@]}"; do
        slug="${fname%.rs}"
        printf '%s\n' "guard_file_${slug}" "guard_file_${slug}_exit"
    done
    for row in "${FORBIDDEN_PATTERNS[@]}"; do
        IFS='|' read -r slug _ <<< "$row"
        printf '%s\n' "guard_pattern_${slug}" "guard_pattern_${slug}_exit"
    done
    printf '%s\n' "matrix_run_a" "matrix_run_a_exit" "matrix_run_b" "matrix_run_b_exit" "matrix_parity_a" "matrix_parity_b" "matrix_determinism"
    e2e_summary
fi

check_no_forbidden_file() {
    local fname="$1"
    if [[ -e "${LAB_SRC_DIR}/${fname}" ]]; then
        echo "FOUND forbidden private module: ${LAB_SRC_DIR}/${fname}" >&2
        return 1
    fi
    echo "absent: crates/fss-cli/src/bin/fss-lab/${fname}"
}

check_no_forbidden_pattern() {
    local pattern="$1"
    local matches
    matches="$(grep -rnF --include='*.rs' -- "$pattern" "$LAB_SRC_DIR" || true)"
    if [[ -n "$matches" ]]; then
        echo "FOUND forbidden pattern '${pattern}':" >&2
        echo "$matches" >&2
        return 1
    fi
    echo "0 matches for '${pattern}' in crates/fss-cli/src/bin/fss-lab"
}

for fname in "${FORBIDDEN_FILES[@]}"; do
    slug="${fname%.rs}"
    e2e_step "guard_file_${slug}" -- check_no_forbidden_file "$fname"
    e2e_expect_exit "guard_file_${slug}_exit" 0
done

for row in "${FORBIDDEN_PATTERNS[@]}"; do
    IFS='|' read -r slug pattern <<< "$row"
    e2e_step "guard_pattern_${slug}" -- check_no_forbidden_pattern "$pattern"
    e2e_expect_exit "guard_pattern_${slug}_exit" 0
done

LAB_BIN="$(e2e_bin "fss-lab")"
WORK_DIR="$(e2e_tmpdir)"

mat_root_a="${WORK_DIR}/matrix_a"
mat_root_b="${WORK_DIR}/matrix_b"
mat_out_a="${WORK_DIR}/matrix_a.json"
mat_out_b="${WORK_DIR}/matrix_b.json"

e2e_step "matrix_run_a" -- bash -c '"$1" matrix --root "$2" > "$3"' _ "$LAB_BIN" "$mat_root_a" "$mat_out_a"
e2e_expect_exit "matrix_run_a_exit" 0
e2e_step "matrix_run_b" -- bash -c '"$1" matrix --root "$2" > "$3"' _ "$LAB_BIN" "$mat_root_b" "$mat_out_b"
e2e_expect_exit "matrix_run_b_exit" 0

if [[ -f "$mat_out_a" && -f "$mat_out_b" ]]; then
    sha_a="$(sha256sum "$mat_out_a" | cut -d' ' -f1)"
    sha_b="$(sha256sum "$mat_out_b" | cut -d' ' -f1)"
    e2e_expect_eq "matrix_parity_a" "$LAB_MATRIX_BASELINE_SHA256" "$sha_a"
    e2e_expect_eq "matrix_parity_b" "$LAB_MATRIX_BASELINE_SHA256" "$sha_b"
    e2e_expect_eq "matrix_determinism" "$sha_a" "$sha_b"
fi

e2e_summary
