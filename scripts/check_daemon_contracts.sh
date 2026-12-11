#!/usr/bin/env bash
# Supplementary daemon regression checks. Local DSR qualification remains release authority.
# Keep the commands here so local runs and hosted feedback exercise the same contracts.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

# Exercise both decoded-frame recipes, real post-motion inference, and explicit budget gaps
# before the daemon integration surface. These contracts are shared by native and hosted runs.
cargo test --locked --offline -p fss-reference --lib ingest::model_pool::tests

cargo test --locked --offline -p fss-daemon --all-targets

cargo test --locked --offline -p fss-cli \
    --test dashboard_live_contract \
    --test mcp_14_ops_adversarial_e2e
