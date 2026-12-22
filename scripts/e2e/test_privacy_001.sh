#!/usr/bin/env bash
# TEST-PRIVACY-001 (`fss-x4a.28.21`, GATE-120, wired into QL-PRIVACY-001):
# Unified direct-local proof family for:
#   1. mask_before_boundary (FSS-092 reprojection, CLI privacy mask, payment-zone & UVC audio hard-off)
#   2. retention            (DOC-010 audio hard-off, retention deadline & cohort contracts)
#   3. deletion_closure     (index proof, source deletion closure, audit role, legal holds, CLI scope, SLO-DELETE-001)
#   4. bundle_redaction     (FLDT Ed25519 rights leases, raw export privacy CLI & secret_leak_scan)
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [[ "${1:-}" == "--list" ]]; then
  python3 - "$ROOT" <<'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("m", pathlib.Path(sys.argv[1]) / "scripts" / "test_privacy_001_manifest.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for sid, pillar, kind, pkg, items in mod.STAGE_PLAN:
    print(f"{sid}\t{pillar}\t{kind}\t{pkg or '-'}\t{','.join(items)}")
PY
  exit 0
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ART_DIR="$ROOT/qualification-artifacts/test-privacy-001"
RUN_DIR="$ART_DIR/run_${STAMP}"
mkdir -p "$RUN_DIR"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_ENABLED=false
export RCH_SHIM_LOCAL_IDE=1

echo "[test-privacy-001] Pre-check: manifest verifier, tamper/canary/expiry refusals & QL-PRIVACY-001 wiring tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_privacy_001_manifest.py" -v

echo "[test-privacy-001] Executing all 4 normative pillars (14 compiled Rust contract suites + secret_leak_scan)"
python3 "$ROOT/scripts/test_privacy_001_manifest.py" run \
  --repo-root "$ROOT" \
  --run-dir "$RUN_DIR" \
  --stamp "$STAMP"

echo "[test-privacy-001] Standalone offline manifest verification"
python3 "$ROOT/scripts/test_privacy_001_manifest.py" verify \
  --manifest "$RUN_DIR/manifest.json"

SUMMARY_PATH="$ART_DIR/summary_${STAMP}.json"
cp "$RUN_DIR/manifest.json" "$SUMMARY_PATH"
echo "[test-privacy-001] PASS: verified manifest -> $SUMMARY_PATH"
