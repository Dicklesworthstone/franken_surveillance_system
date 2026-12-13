#!/usr/bin/env bash
# Synthetic camera replay. Set FSS_RC_SOAK_OUT to a fresh absolute directory for per-tick records.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
exec python3 -B scripts/e2e/rc_contract.py t28 "$@"
