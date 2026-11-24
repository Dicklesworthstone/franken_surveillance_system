#!/usr/bin/env bash
# Package tracked source (and optionally the pinned Rust toolchain) for offline debugging.
# Keeps packaging logic in-tree rather than inline in GitHub Actions workflow YAML (FSS-193).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

mode="${1:?mode required: gzip-toolchain | gzip-source-only | xz-toolchain}"
out="${2:?output directory required}"
channel="$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\(.*\)"/\1/p' "$root/rust-toolchain.toml")"
channel="${channel:-nightly-2026-08-31}"

mkdir -p "$out"

case "$mode" in
  gzip-toolchain)
    git archive HEAD | gzip -1 > "$out/source.tar.gz"
    compiler="$(rustup which --toolchain "$channel" rustc)"
    toolchain="$(dirname "$(dirname "$compiler")")"
    tar -C "$toolchain" -czf "$out/toolchain.tar.gz" bin lib
    git rev-parse HEAD > "$out/commit.txt"
    (cd "$out" && sha256sum source.tar.gz toolchain.tar.gz > SHA256SUMS)
    ;;
  gzip-source-only)
    git archive HEAD | gzip -1 > "$out/source.tar.gz"
    git rev-parse HEAD > "$out/commit.txt"
    (cd "$out" && sha256sum source.tar.gz > SHA256SUMS)
    ;;
  xz-toolchain)
    git rev-parse HEAD > "$out/source.commit"
    git archive HEAD | xz -T2 -1 > "$out/source.tar.xz"
    sysroot="$(rustup run "$channel" rustc --print sysroot)"
    rustup run "$channel" rustc -vV > "$out/compiler.txt"
    XZ_OPT='-T2 -1' tar -C "$sysroot" -cJf "$out/toolchain.tar.xz" bin lib
    (cd "$out" && sha256sum source.tar.xz toolchain.tar.xz > SHA256SUMS)
    ;;
  *)
    echo "Usage: $0 <gzip-toolchain|gzip-source-only|xz-toolchain> <output-dir>" >&2
    exit 2
    ;;
esac
