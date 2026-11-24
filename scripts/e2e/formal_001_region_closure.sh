#!/usr/bin/env bash
# FORMAL-001 (fss-x4a.1.23.1): Region closure leaves no live obligations —
# machine-checked Lean 4.32.0 unbounded inductive safety/monotonicity/liveness/counterexample
# proof (16 theorems, zero sorry, zero custom axioms) plus executable Rust conformance and
# 500-schedule state-machine exploration.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/formal_001_region_closure.sh"
e2e_init "formal_001_region_closure" "fss-x4a.1.23.1" "$@"

LEAN_BIN="${FSS_LEAN_BIN:-${HOME}/.elan/toolchains/leanprover--lean4---v4.32.0/bin/lean}"
if [[ ! -x "${LEAN_BIN}" ]]; then
    LEAN_BIN="$(command -v lean || true)"
fi

e2e_step "lean4_verify_formal_001" bash -c '
    set -euo pipefail
    lean_bin="$1"
    proof="proofs/lean4/Formal001RegionClosure.lean"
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
    audited="$(echo "${out}" | grep -cE "depends on axioms:|does not depend on any axioms" || true)"
    if [[ "${audited}" -lt 16 ]]; then
        echo "FAIL: expected 16 #print axioms audits, got ${audited}" >&2
        exit 1
    fi
    bad="$(echo "${out}" | grep "depends on axioms:" | grep -vE "depends on axioms: \[(propext|Classical\.choice|Quot\.sound|, )+\]$" || true)"
    if [[ -n "${bad}" ]]; then
        echo "FAIL: unexpected non-standard axioms: ${bad}" >&2
        exit 1
    fi
    echo "FORMAL-001 Lean 4 verification passed (${audited} audited theorems, zero sorry, zero custom axioms)"
' -- "${LEAN_BIN}"

e2e_cargo_test "fss-runtime" "formal_001_region_closure_conformance"
e2e_summary
