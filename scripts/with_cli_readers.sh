#!/usr/bin/env bash
# The simulator package does not build the CLI programs it drives. Keep fresh
# copies outside the shared target directory until the local harness exits.
# For an independent check, set FSS_CLI_READERS_DIR to a fresh absolute path.
# Its private bin directory then survives the run, including on test failure.
set -euo pipefail
cd "$(dirname "$0")/.."
unset FSS_MULTICALL_ARGV0
if [[ -n "${FSS_CLI_READERS_DIR:-}" ]]; then
    work="$FSS_CLI_READERS_DIR"
    if [[ "$work" != /* ]]; then
        echo "FSS_CLI_READERS_DIR must be an absolute path" >&2
        exit 2
    fi
    mkdir -m 700 -- "$work"
else
    work="$(mktemp -d "${TMPDIR:-/tmp}/fss-readers.XXXXXX")"
    trap 'rm -rf -- "$work"' EXIT
fi
bin="$(cd "$work" && pwd)/bin"
python3 -B scripts/package_cli.py --build debug --readers "$bin" --alias fss-file --alias fss-event
suffix=""
if [[ -x "$bin/fss.exe" ]]; then suffix=".exe"; fi
export FSS_BIN_FSS="$bin/fss$suffix"
export FSS_BIN_FSS_MCP="$bin/fss-mcp$suffix"
export FSS_BIN_FSS_FILE="$bin/fss-file$suffix"
export FSS_BIN_FSS_EVENT="$bin/fss-event$suffix"
"$@"
