#!/usr/bin/env bash
# Risk Controls & Residual Exposure E2E Qualification Script (`RISK-027`, `RISK-022`, `RISK-005`, `RISK-010`).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/risk-controls/run_${STAMP}"
echo "[risk-controls] Stage 1/2: Unit, cancellation, and live mitigation verification tests"
python3 -B -m unittest discover -s "$ROOT/tests" -p "test_risk_controls_verifier.py" -v

echo "[risk-controls] Stage 2/2: Verify compiled controls and publish the checked report and event summary"
python3 -B "$ROOT/scripts/risk_controls_verifier.py" --repo-root "$ROOT" --out-dir "$OUT_DIR" --publish-summary
