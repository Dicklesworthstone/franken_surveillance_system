#!/usr/bin/env bash
set -euo pipefail

# RC-T14 — Mondrian Group-Conditional Conformal Calibration, Leakage Guards,
# 10,000-Hour Sequential E-Value Null Supermartingale Proof, IPS/DR Off-Policy Shadow Eval,
# INV-074 Human-Gate Refusal, and Honest Real-Footage Gauntlet (`WP-140` / `GATE-080`).
#
# Supports:
#   --working-tree      Run against active working tree (default: disposable git archive)
#   --owner-corpus DIR  Compatibility only. Never opened or credited by this synthetic lane.
#   --out-dir DIR       Output artifact directory (default: qualification-artifacts/reality-check-2026-12-12/rc-t14)

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORKING_TREE=0
OWNER_INPUT=not_supplied
OUT_DIR="${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t14"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      WORKING_TREE=1
      shift
      ;;
    --owner-corpus)
      [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || { echo "missing --owner-corpus argument" >&2; exit 2; }
      OWNER_INPUT=withheld
      echo "[rc-t14] Synthetic evaluation only. Owner input withheld pending authorized field evaluation." >&2
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
export FSS_TEST_LOG_DIR="${OUT_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"
export RCH_ENABLED=false

WORK_DIR="${REPO_ROOT}"
ARCHIVE_TMP=""
if [[ "${WORKING_TREE}" -eq 0 ]]; then
  ARCHIVE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss_rc_t14_archive.XXXXXX")"
  trap '[[ -n "${ARCHIVE_TMP}" ]] && rm -rf "${ARCHIVE_TMP}"' EXIT
  git -C "${REPO_ROOT}" archive HEAD | tar -x -C "${ARCHIVE_TMP}"
  WORK_DIR="${ARCHIVE_TMP}"
fi

cd "${WORK_DIR}"

echo "[rc-t14] Stage 1/5: Conformal leakage & split-disjointness guards + INV-055 generation pinning"
cargo test --locked --offline -j 8 -p fss-fusion --test conformal_leakage_guard_tests -- --nocapture

echo "[rc-t14] Stage 2/5: Mondrian 6-slice empirical coverage, unseen/sparse fallback, BOCPD freeze, IPS/DR oracle & INV-074 human gate"
cargo test --locked --offline -j 8 -p fss-fusion --test mondrian_slice_coverage_tests -- --nocapture

echo "[rc-t14] Stage 3/5: 10,000-hour sequential e-value null supermartingale proof & Ville inequality"
cargo test --locked --offline -j 8 -p fss-fusion --test evalue_null_supermartingale_tests -- --nocapture

echo "[rc-t14] Stage 4/5: Score the synthetic holdout with the compiled evaluator"
cargo build --locked --offline -j 8 -p fss-cli --bin fss
TARGET_DIR="$(cargo metadata --locked --no-deps --format-version 1 --offline | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
FSS_BIN="${TARGET_DIR}/debug/fss"
python3 -B scripts/e2e/rc_t14_smoke.py evaluate "${OUT_DIR}" "${FSS_BIN}" "${RUN_ID}" "${OWNER_INPUT}"

echo "[rc-t14] Stage 5/5: Verify all seven unique steps, inputs, evaluator and report"
python3 -B scripts/e2e/rc_t14_smoke.py summarize "${OUT_DIR}" "${FSS_BIN}" "${RUN_ID}" "${OWNER_INPUT}"
