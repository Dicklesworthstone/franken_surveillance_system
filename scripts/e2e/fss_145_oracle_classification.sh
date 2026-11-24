#!/usr/bin/env bash
# FSS-145 (fss-x4a.14.16): Classify model oracle results as agree/diverge/error-only/unexercised e2e.
# Verifies canonical 4-class oracle classification (SCHEMA-DOMAIN-MODEL-ORACLE-CLASSIFICATION-001),
# granular sub-reasons, forensic divergence pinpointing, anti-laundering rollup law, tamper refusal,
# and honest unexercised reporting when isolated lab onnxruntime/torch engines are absent.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_145_oracle_classification.sh"
e2e_init "fss_145_oracle_classification" "fss-x4a.14.16" "$@"
e2e_step "lab_onnxruntime_probe" \
  python3 scripts/model_differential_oracle.py --engine onnxruntime --probe
e2e_step "lab_pytorch_probe" \
  python3 scripts/model_differential_oracle.py --engine pytorch --probe
e2e_cargo_test "fss-model-ir" "model_differential_harness_contract"
e2e_summary
