#!/usr/bin/env bash
# FORMAL-010 (fss-x4a.1.23.10): Time uncertainty composition is conservative —
# machine-checked Lean 4.32.0 interval lemmas (zero sorry, zero custom axioms)
# plus executable Rust conformance and finite-width overflow gap replay.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/formal_010_time_uncertainty.sh"
e2e_init "formal_010_time_uncertainty" "fss-x4a.1.23.10" "$@"

LEAN_BIN="${FSS_LEAN_BIN:-${HOME}/.elan/toolchains/leanprover--lean4---v4.32.0/bin/lean}"
if [[ ! -x "${LEAN_BIN}" ]]; then
    LEAN_BIN="$(command -v lean || true)"
fi

e2e_step "lean4_verify_formal_010" bash -c '
    set -euo pipefail
    lean_bin="$1"
    proof="proofs/lean4/Formal010TimeUncertainty.lean"
    if [[ -z "${lean_bin}" || ! -x "${lean_bin}" ]]; then
        echo "missing Lean 4 binary" >&2
        exit 1
    fi
    version="$("${lean_bin}" --version)"
    echo "toolchain=${version}"
    echo "proof_sha256=$(sha256sum "${proof}" | awk "{print \$1}")"
    out="$("${lean_bin}" "${proof}" 2>&1)"
    echo "${out}"
    if echo "${out}" | grep -qE "sorryAx|declaration uses .sorry.|error:"; then
        echo "FAIL: Lean proof failed or depends on sorryAx" >&2
        exit 1
    fi
    axiom_lines="$(echo "${out}" | grep -c "depends on axioms:" || true)"
    if [[ "${axiom_lines}" -lt 24 ]]; then
        echo "FAIL: expected 24 #print axioms audits, got ${axiom_lines}" >&2
        exit 1
    fi
    # Reject any non-standard custom axiom (only propext, Classical.choice, Quot.sound allowed).
    bad="$(echo "${out}" | grep "depends on axioms:" | grep -vE "depends on axioms: \[(propext|Classical\.choice|Quot\.sound|, )+\]$" || true)"
    if [[ -n "${bad}" ]]; then
        echo "FAIL: unexpected non-standard axioms: ${bad}" >&2
        exit 1
    fi
    echo "FORMAL-010 Lean 4 verification passed (${axiom_lines} audited theorems, zero sorry, zero custom axioms)"
' -- "${LEAN_BIN}"

e2e_cargo_test "fss-core" "formal_010_time_uncertainty_conformance"
e2e_summary
