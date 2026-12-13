#!/usr/bin/env bash
# Pass an optional commit or tree. JSONL results go to stdout.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
# Run the driver's own version from the requested tree. This keeps archived
# receipts reproducible across later additions to the contract.
exec python3 -B - "$@" <<'PY'
import pathlib
import subprocess
import sys
import tempfile

if len(sys.argv) > 2:
    raise SystemExit("expected at most one source commit or tree")
ref = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
source = subprocess.check_output(
    ["git", "rev-parse", "--verify", "--end-of-options", ref + "^{}"], text=True
).strip()
with tempfile.TemporaryDirectory(prefix="fss-t22-driver-") as tmp:
    for name in ("rc_contract.py", "rc_site.py"):
        pathlib.Path(tmp, name).write_bytes(
            subprocess.check_output(["git", "show", source + ":scripts/e2e/" + name])
        )
    raise SystemExit(subprocess.call(
        [sys.executable, "-B", str(pathlib.Path(tmp, "rc_contract.py")), "t22", source]
    ))
PY
