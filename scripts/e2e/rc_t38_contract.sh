#!/usr/bin/env bash
# Linux loopback fixtures with a calibrated file access witness. No device or external account.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
exec python3 -B scripts/e2e/rc_contract.py t38 "$@"
