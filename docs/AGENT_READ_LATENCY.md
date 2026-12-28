# Four readers on an eight-camera site

RC-119 and RC-T107 measure a local, generated workload on Linux. The test
starts a real daemon supervisor inside its process, drives eight synthetic
sensors every 12 ms, and starts installed MCP servers over stdio. It uses
the installed file and event companions. It does not test a physical camera
or qualify a native release.

## Collect a series

Use a clean source tree, the pinned toolchain with dependencies cached,
GNU time, a private output directory outside the source tree, and a fresh
install path. Set `output` and `installed` to absolute paths. Label the load
from separate host observations. Repeat under idle and busy conditions
with the same binaries, CPU placement and storage. The label alone proves
nothing about host contention.

```bash
set -euo pipefail
umask 077
python3 -B scripts/package_cli.py --build release --require-clean "$installed"
python3 -B tests/test_cli_packaging.py --installed "$installed"
binding=$(python3 -B scripts/tree_admission_check.py --root "$PWD" --require-clean --emit-env)
while IFS='=' read -r key value; do
  case "$key" in
    FSS_BUILD_ADMISSION_DIGEST|FSS_BUILD_CLEAN_TREE|FSS_BUILD_GIT_COMMIT|FSS_BUILD_GIT_TREE|FSS_BUILD_MANIFEST_ROOT|FSS_BUILD_SOURCE_MODE)
      export "$key=$value" ;;
    *) exit 2 ;;
  esac
done <<< "$binding"
cargo test --release --locked --offline -p fss-cli --no-run \
  --test mcp_14_ops_adversarial_e2e --message-format=json > "$output/build.jsonl"
suite=$(jq -ser '[.[] | select(.reason=="compiler-artifact" and
  .target.name=="mcp_14_ops_adversarial_e2e" and .executable) | .executable]
  | if length==1 then .[0] else error("expected one harness") end' "$output/build.jsonl")
sha256sum "$suite" > "$output/suite.sha256"
read -r suite_hash _ < "$output/suite.sha256"
condition=busy
python3 -B scripts/e2e/rc_t107_collect.py --suite "$suite" \
  --suite-sha256 "$suite_hash" --installed "$installed" \
  --condition "$condition" --count 10 "$output/$condition"
```

A series includes every trial, even a slow one. Each destination is new.
The collector refuses missing work, changed binaries or inconsistent source
identities. Keep the printed source ID and measurement digest separately.
Exit 1 means a measured miss. Exit 2 means the evidence is incomplete or
inconsistent. Neither permits a passing claim. A short `diagnostic` run can
help isolate a bottleneck. The pinned reader requires at least ten trials.

## Read the result independently

Supply the original full commit or archive manifest as `source_id` and the
independently retained `sha256:…` measurement identity as `study_digest`.
The reader opens local records only. Use `--inspect` in place of `--pin`
and its argument to compute an untrusted identity.

```bash
FSS_MCP_READ_TRIAL="$output/$condition/trial-1" \
  python3 -B -m unittest discover -s tests -p test_mcp_read_latencies.py
python3 -B scripts/check_mcp_read_latencies.py "$output/$condition" \
  --source "$source_id" --condition "$condition" --pin "$study_digest"
```

The study transcript records per-client order, IDs, sizes, digests, timing,
the typed follow cursor and refusal state. It omits request and reply previews.
Keep the directory private. The reader reconstructs the timed calls and
compares all 237 calls with the expected sequence, including the denials.
It checks privacy evidence, live load, ring pressure and shutdown before
accepting a latency result. It cannot establish the meaning of arbitrary
reply bytes from hashes alone. Run the corresponding query, operational,
orientation and media contracts against the same build.

* Warm orientation has 20 samples and must stay below 10,000 µs at p99.
* Each of four readers makes six rounds of orientation, cameras, events
  and follow. All 96 calls count toward the strict p99 below 15,000 µs.
* Four first reads and eight H3 requests are reported separately. They
  never replace a slower call. The ring limit remains 4 MiB.
* Sort integer microseconds and use zero-based index
  `floor((n - 1) × 99 / 100)`. For 96 calls that is 94. Retain the maximum.
  Recompute the pooled distribution from the samples. Every individual
  run must still pass.

## Read scope

Camera counts come from committed metadata plus any independently available
live status. Event pages retain the orientation warnings and current
deletion checks, including at a historical anchor. Neither read certifies
media availability, physical absence or spool health. The advisory memory
reader verifies publication contents without a writer probe. It always
marks that inspection possibly stale. Use `fss doctor` for full inspection.
