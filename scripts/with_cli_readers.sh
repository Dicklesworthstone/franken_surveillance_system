#!/usr/bin/env bash
# The simulator package does not build the CLI programs it drives. Keep fresh
# copies outside the shared target directory until the local harness exits.
set -euo pipefail
cd "$(dirname "$0")/.."
unset FSS_MULTICALL_ARGV0
work="$(mktemp -d "${TMPDIR:-/tmp}/fss-readers.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
bin="$(cd "$work" && pwd)/bin"
python3 -B scripts/package_cli.py --build debug --readers "$bin" --alias fss-file --alias fss-event
suffix=""
if [[ -x "$bin/fss.exe" ]]; then suffix=".exe"; fi
export FSS_BIN_FSS="$bin/fss$suffix"
export FSS_BIN_FSS_MCP="$bin/fss-mcp$suffix"
export FSS_BIN_FSS_FILE="$bin/fss-file$suffix"
export FSS_BIN_FSS_EVENT="$bin/fss-event$suffix"
"$@"
