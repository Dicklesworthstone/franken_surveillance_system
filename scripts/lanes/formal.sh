#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RECEIPT_DIR="${FSS_FORMAL_RECEIPT_DIR:-$ROOT/qualification-artifacts/local/$(date -u +%Y%m%dT%H%M%SZ)-formal}"
exec python3 "$ROOT/scripts/ql_formal_lane.py" --repo-root "$ROOT" --receipt-dir "$RECEIPT_DIR" "$@"
