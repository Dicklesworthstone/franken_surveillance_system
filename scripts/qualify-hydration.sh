#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
TOOLCHAIN="$(python3 - <<'PY'
import pathlib
import tomllib
print(tomllib.loads(pathlib.Path("rust-toolchain.toml").read_text())["toolchain"]["channel"])
PY
)"
unset FSS_MULTICALL_ARGV0
WORK="$(mktemp -d "${TMPDIR:-/tmp}/fss-hydration-qualification.XXXXXX")"
trap 'rm -rf "${WORK}"' EXIT
rustup run "${TOOLCHAIN}" python3 -B scripts/package_cli.py --build debug "$WORK/bin" --alias fss-hydration-rehearsal
BINARY="$WORK/bin/fss-hydration-rehearsal"
[[ -f "${BINARY}.exe" ]] && BINARY="${BINARY}.exe"

for scenario in success budget-fallback privacy-denied expired h4-denied h4-qualified; do
  "${BINARY}" --scenario "${scenario}" > "${WORK}/${scenario}.first.ndjson"
  "${BINARY}" --scenario "${scenario}" > "${WORK}/${scenario}.second.ndjson"
done
python3 scripts/check_hydration_transcript.py "${WORK}"
