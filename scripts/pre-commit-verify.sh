#!/usr/bin/env bash
# Lightweight compile/test pre-commit gate.
# Consumer: developers and coding agents committing Rust changes.
# Defect class: 51/618 uncompiled commits landed on origin/main (4 compile errors, 32 failing fss-daemon tests).
# Deletion condition: remove if superseded by a mandatory native merge-queue check.
set -euo pipefail

if command -v rch >/dev/null 2>&1; then
  exec rch exec -- cargo check --locked --offline --workspace --lib --bins
else
  exec cargo check --locked --offline --workspace --lib --bins
fi
