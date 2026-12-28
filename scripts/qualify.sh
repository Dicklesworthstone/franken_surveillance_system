#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Supplemental reference tests run the same loopback fixtures locally and in CI.
# This entrypoint does not participate in the release lane or receipt matrix.
if [[ "${1:-}" == "--recording-lifecycle" ]]; then
  if (( $# != 1 )); then
    printf 'usage: %s --recording-lifecycle\n' "$0" >&2
    exit 4
  fi
  exec bash "$ROOT/scripts/check_recording_lifecycle.sh" all
fi
# Sealed-offline qualification (fss-x4a.26.3, DEP-AUD-027): every cargo process started below,
# including the `cargo metadata` cargo-fmt runs internally, inherits Cargo's offline mode, and
# every cargo invocation also passes --offline. This seals Cargo resolution only; it is not
# OS-level network isolation (no network namespace / `unshare -n` is used).
export CARGO_NET_OFFLINE=true
# rustup must not fetch a missing pinned toolchain either (DEP-AUD-027); RUSTUP_AUTO_INSTALL=0 was
# observed honoured by rustup 1.29.1. `rustup run` without --install does not install regardless.
export RUSTUP_AUTO_INSTALL=0
# OS-level network seal (fss-x4a.26.3, FSS-183): when `unshare -n` works, every lane step runs
# inside a network namespace whose only interface is down loopback, so build scripts, tests, and
# doc tooling cannot reach the network even by accident - stronger than the Cargo/rustup env
# seals above, which remain in force as defense in depth. When the namespace primitive is
# unavailable the run degrades to the env-only seal and the netseal step records that in the
# receipt; FSS_SEAL_NETWORK=required upgrades the degraded path to a hard failure (controlled
# DSR hosts must provide unshare).
SEAL_MODE="namespace"
if ! command -v unshare >/dev/null 2>&1 || ! unshare -n true 2>/dev/null; then
  SEAL_MODE="unavailable"
fi
if [[ "$SEAL_MODE" == "unavailable" && "${FSS_SEAL_NETWORK:-auto}" == "required" ]]; then
  printf 'FSS_SEAL_NETWORK=required but unshare -n is unavailable; refusing to run unsealed\n' >&2
  exit 5
fi
export QUALIFY_SEAL_MODE="$SEAL_MODE"
# Hermetic environment (fss-n4xr9): strip toolchain-injection variables at run time so a caller
# cannot smuggle -Z features, a different toolchain, or build-behavior flags into the lanes past
# the static text checks. The scrub deny-list is prefix-aware (CARGO_UNSTABLE_*, RUSTDOC_*) and
# keeps everything the lanes legitimately need (PATH, HOME, CARGO_HOME, RUSTUP_HOME,
# CARGO_NET_OFFLINE, RUSTUP_AUTO_INSTALL, QUALIFY_SEAL_MODE and lane-specific FSS_*).
SCRUB_DENY_PREFIXES=("CARGO_UNSTABLE_" "RUSTDOC_")
SCRUB_DENY_EXACT=(
  RUSTUP_TOOLCHAIN RUSTFLAGS RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
  RUSTC_BOOTSTRAP RUST_MIN_STACK CARGO CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_DIR
  CARGO_BUILD_TARGET_DIR CARGO_BUILD_BUILD_DIR
  FSS_MULTICALL_ARGV0
)
SCRUB_FLAGS=()
SCRUBBED_LIST=""
while IFS='=' read -r var _; do
  scrub_it=0
  for exact in "${SCRUB_DENY_EXACT[@]}"; do
    [[ "$var" == "$exact" ]] && { scrub_it=1; break; }
  done
  if ((scrub_it == 0)); then
    for prefix in "${SCRUB_DENY_PREFIXES[@]}"; do
      [[ "$var" == "$prefix"* ]] && { scrub_it=1; break; }
    done
  fi
  if ((scrub_it == 1)); then
    SCRUB_FLAGS+=(-u "$var")
    SCRUBBED_LIST+="$var "
  fi
done < <(env)
if ((${#SCRUB_FLAGS[@]} > 0)); then
  printf 'hermetic env scrub: unsetting %s\n' "$SCRUBBED_LIST" >&2
fi
# rustc flag-recording wrapper (fss-x4a.26.3, FSS-183): a PATH-prepended rustc shim
# refuses -Z at the point of injection and records every invocation for audit.
# The shim execs the real rustc (resolved before PATH modification). PATH-only:
# RUSTC is not overridden, so the toolchain-identity check remains satisfied.
REAL_RUSTC="$(command -v rustc 2>/dev/null || printf '')"
if [[ -z "$REAL_RUSTC" ]]; then
  printf 'rustc not found on PATH; cannot install the sealed rustc wrapper\n' >&2
  exit 5
fi
RUSTC_WRAPPER_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-rustc-seal.XXXXXX")"
FSS_RUSTC_LOG="$(mktemp "${TMPDIR:-/tmp}/fss-rustc-log.XXXXXX")"
export FSS_RUSTC_LOG
cleanup_rustc_wrapper() {
  rm -f "${FSS_RUSTC_LOG:-}" "${RUSTC_WRAPPER_DIR:-}/rustc" 2>/dev/null || true
  rmdir "${RUSTC_WRAPPER_DIR:-}" 2>/dev/null || true
}
trap cleanup_rustc_wrapper EXIT
{
  echo '#!/usr/bin/env bash'
  echo 'set -Eu'
  echo 'for arg in "$@"; do'
  echo '  if [[ "$arg" == "-Z" || "$arg" == "-Z"* ]]; then'
  echo '    printf "FSS-RUSTC-SEAL: refused -Z flag in sealed qualification: %s\n" "$arg" >&2'
  echo '    exit 101'
  echo '  fi'
  echo 'done'
  echo 'if [[ -n "${FSS_RUSTC_LOG:-}" ]]; then'
  echo '  printf "rustc %s\n" "$*" >> "${FSS_RUSTC_LOG}"'
  echo 'fi'
  echo "exec '${REAL_RUSTC}' \"\$@\""
} > "$RUSTC_WRAPPER_DIR/rustc"
chmod +x "$RUSTC_WRAPPER_DIR/rustc"
export PATH="$RUSTC_WRAPPER_DIR:$PATH"
LANE="full"
RECEIPT_DIR="${FSS_RECEIPT_DIR:-}"
QUALIFY_TARGET_DIR="${FSS_QUALIFY_TARGET_DIR:-}"
WRITE_RECEIPT=1

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/qualify.sh [--lane LANE] [--receipt-dir DIR] [--target-dir DIR] [--no-receipt]
       scripts/qualify.sh [policy|docs|rust|full|reference|lab|adapter|media|archive|model|geometry|threat|agent|privacy|security|custody|perf|scale-benchmark|macos-parity|native|linux-native|macos-native|windows-native|release-preflight|release]
       scripts/qualify.sh --recording-lifecycle

The repository-local qualifier is the semantic qualification entrypoint. Doodlestein
Self-Releaser executes it from clean, exact source/sibling snapshots on controlled native hosts.
Only a clean Git root receives a commit and tree identity. A change to this binding fails the run.
Unbound local diagnostics carry unknown identities and cannot qualify a release.
Workflow YAML is a portable supplementary job graph and contains no unique release authority.
--target-dir selects the capacity probe and both Cargo output directories. Relative paths
start at the repository root. The defaults in order are FSS_QUALIFY_TARGET_DIR,
FSS_CAPACITY_PATH and the workspace target directory. Inherited Cargo paths are scrubbed.
--recording-lifecycle runs supplemental locked, offline recorder, review, and event contracts.

Implemented now: policy, docs, rust, full, release-preflight, release, plus claim/reusable lanes
under scripts/lanes/ (reference, lab, adapter, media, archive, model, geometry, threat, agent,
privacy, security, custody, perf, scale-benchmark, macos-parity, native, linux-native,
macos-native, windows-native). Any missing lane script fails closed.
USAGE
}

while (($#)); do
  case "$1" in
    --lane) LANE="${2:?missing lane after --lane}"; shift 2 ;;
    --receipt-dir) RECEIPT_DIR="${2:?missing directory after --receipt-dir}"; shift 2 ;;
    --target-dir) QUALIFY_TARGET_DIR="${2:?missing directory after --target-dir}"; shift 2 ;;
    --no-receipt) WRITE_RECEIPT=0; shift ;;
    -h|--help) usage; exit 0 ;;
    policy|docs|rust|full|reference|lab|adapter|media|archive|model|geometry|threat|agent|privacy|security|custody|perf|scale-benchmark|macos-parity|native|linux-native|macos-native|windows-native|release-preflight|release)
      LANE="$1"; shift ;;
    *) printf 'unknown argument or lane: %s\n' "$1" >&2; usage; exit 4 ;;
  esac
done

case "$LANE" in
  policy|docs|rust|full|reference|lab|adapter|media|archive|model|geometry|threat|agent|privacy|security|custody|perf|scale-benchmark|macos-parity|native|linux-native|macos-native|windows-native|release-preflight|release) ;;
  *) printf 'unknown qualification lane: %s\n' "$LANE" >&2; usage; exit 4 ;;
esac

# Rehearsals are available directly through the lane scripts. Registered
# qualification and the release aggregate always require live native execution.
native_lane_id=""
case "$LANE" in
  linux-native) native_lane_id=QL-LINUX-001; native_target=x86_64-unknown-linux-gnu ;;
  macos-native) native_lane_id=QL-MACOS-001; native_target=aarch64-apple-darwin ;;
  windows-native) native_lane_id=QL-WINDOWS-001; native_target=x86_64-pc-windows-msvc ;;
  native|release)
    native_lane_id=QL-NATIVE-001
    native_target="${FSS_TARGET_TRIPLE:-${CARGO_BUILD_TARGET:-}}"
    if [[ -z "$native_target" ]]; then
      native_target="$(python3 -B -c 'import sys; sys.path.insert(0, sys.argv[1]); import ql_native_lane as q; print(q.detect_host_triple())' "$ROOT/scripts")"
    fi
    ;;
esac
if [[ -n "$native_lane_id" ]]; then
  if [[ "${FSS_NATIVE_EXECUTION_MODE:-live_native}" != live_native ||
        "${FSS_NATIVE_EXECUTE_CARGO:-1}" != 1 ||
        "${FSS_TARGET_TRIPLE:-$native_target}" != "$native_target" ||
        "${CARGO_BUILD_TARGET:-$native_target}" != "$native_target" ]]; then
    printf '%s requires a live %s build. Run the lane script directly for self-tests.\n' "$LANE" "$native_target" >&2
    exit 4
  fi
  export FSS_TARGET_TRIPLE="$native_target"
fi

cd "$ROOT" || exit 1
started_ns="$(python3 - <<'PY'
import time
print(time.time_ns())
PY
)"
# Every run owns a fresh directory and an exclusively created commands.jsonl: same-second runs of
# the same lane get distinct directories, and an explicit directory that already holds another
# run's log is refused (exit 4) instead of truncated.
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-${LANE}")" || exit $?
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")" || exit $?
fi
records="$RECEIPT_DIR/commands.jsonl"
final_status="passed"

append_record() {
  local id="$1" status="$2" digest="$3"
  shift 3
  python3 - "$records" "$id" "$status" "$digest" "$@" <<'PY'
import json
import os
import pathlib
import sys
path = pathlib.Path(sys.argv[1])
record = {"id": sys.argv[2], "status": sys.argv[3], "outputDigest": sys.argv[4], "argv": sys.argv[5:]}
with path.open("a", encoding="utf-8") as handle:
    handle.write(json.dumps(record, separators=(",", ":")) + "\n")
    handle.flush()
    os.fsync(handle.fileno())
PY
}

run() {
  local id="$1"
  shift
  local log="$RECEIPT_DIR/${id}.log"
  printf '==> [%s]' "$id" >&2
  printf ' %q' "$@" >&2
  printf '\n' >&2
  # Both writers append. A late stdout open must never truncate earlier stderr.
  local out_fd err_fd out_pid err_pid rc out_rc err_rc
  : > "$log"
  exec {out_fd}> >(tee -a "$log")
  out_pid=$!
  exec {err_fd}> >(tee -a "$log" >&2)
  err_pid=$!
  set +e
  if declare -f "$1" > /dev/null 2>&1; then
    # The local log-capture tests also exercise shell functions. A namespace
    # step must always name an executable. Never run an unsealed fallback.
    if [[ "$SEAL_MODE" == "namespace" ]]; then
      printf 'sealed step %s requires an executable\n' "$id" >&2
      false
    else
      "$@"
    fi
  elif [[ "$SEAL_MODE" == "namespace" ]]; then
    env "${SCRUB_FLAGS[@]}" unshare -n "$@"
  else
    env "${SCRUB_FLAGS[@]}" "$@"
  fi 1>&"$out_fd" 2>&"$err_fd"
  rc=$?
  # Close the producers before waiting. Hash only after both writers have
  # drained. Preserve a command failure even if capture failed as well.
  exec {err_fd}>&- {out_fd}>&-
  wait "$err_pid"
  err_rc=$?
  wait "$out_pid"
  out_rc=$?
  if ((rc == 0)); then
    rc=$((out_rc != 0 ? out_rc : err_rc))
  fi
  set -e
  local digest
  digest="sha256:$(python3 - "$log" <<'PY'
import hashlib
import pathlib
import sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"
  if ((rc == 0)); then
    append_record "$id" passed "$digest" "$@"
  else
    append_record "$id" failed "$digest" "$@"
    final_status="failed"
    return "$rc"
  fi
}

pinned_toolchain() {
  python3 - <<'PY'
import pathlib
import tomllib
print(tomllib.loads(pathlib.Path("rust-toolchain.toml").read_text())["toolchain"]["channel"])
PY
}

semantic_plane_doctest_map() {
  run semantic-plane-doctests python3 - docs/enforcement/three_semantic_planes_contract.md <<'PY'
"""Verifies the ADR-0001 contract doc maps every invariant to a real fss doctest or test."""
import pathlib
import re
import sys

doc_path = pathlib.Path(sys.argv[1])
doc = doc_path.read_text(encoding="utf-8")
errors = []

for line_no, line in enumerate(doc.splitlines(), start=1):
    stripped = line.strip()
    if stripped.startswith("```") or stripped.startswith("~~~"):
        info = stripped[3:].strip()
        if info != "text":
            errors.append(f"{doc_path}:{line_no}: code fence {stripped!r} would be an untested rustdoc block")

invariants = set(re.findall(r"^## Invariant (\d+):", doc, re.MULTILINE))
if not invariants:
    errors.append(f"{doc_path}: no '## Invariant N:' sections found")

row_re = re.compile(
    r"^\|\s*(?P<inv>[^|`]+?)\s*\|\s*`(?P<kind>[^`]+)`\s*\|\s*`(?P<path>[^`]+)`\s*\|"
    r"\s*`(?P<item>[^`]+)`\s*\|\s*`(?P<marker>[^`]+)`\s*\|\s*$",
    re.MULTILINE,
)
rows = [m.groupdict() for m in row_re.finditer(doc)]
mapped = {row["inv"] for row in rows}
for inv in sorted(invariants - mapped):
    errors.append(f"{doc_path}: Invariant {inv} has no enforcement row")
for inv in sorted(mapped - invariants - {"legal-path"}):
    errors.append(f"{doc_path}: enforcement row names unknown invariant {inv!r}")
if not any(row["inv"] == "legal-path" and row["kind"] == "doctest" for row in rows):
    errors.append(f"{doc_path}: no compiling legal-path doctest row")


def attached_doc_blocks(lines, item):
    decl = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:struct|enum|fn|type|trait|mod)\s+" + re.escape(item) + r"\b")
    for index, line in enumerate(lines):
        if not decl.match(line):
            continue
        start = index
        while start > 0 and lines[start - 1].lstrip().startswith(("///", "#[")):
            start -= 1
        docs = [l.lstrip()[3:] for l in lines[start:index] if l.lstrip().startswith("///")]
        docs = [d[1:] if d.startswith(" ") else d for d in docs]
        blocks, info, body = [], None, []
        for text in docs:
            if text.strip().startswith("```"):
                if info is None:
                    info, body = text.strip()[3:].strip(), []
                else:
                    blocks.append((info, "\n".join(body)))
                    info = None
            elif info is not None:
                body.append(text)
        yield blocks


markers_seen = set()
for row in rows:
    path = pathlib.Path(row["path"])
    label = f"Invariant {row['inv']} ({row['marker']})"
    if row["marker"] in markers_seen:
        errors.append(f"{label}: marker listed twice")
    markers_seen.add(row["marker"])
    if not path.is_file():
        errors.append(f"{label}: {path} does not exist")
        continue
    lines = path.read_text(encoding="utf-8").splitlines()
    if row["kind"] == "test":
        if not re.search(r"#\[test\]\s*\n\s*fn\s+" + re.escape(row["item"]) + r"\s*\(", "\n".join(lines)):
            errors.append(f"{label}: no #[test] fn {row['item']} in {path}")
        continue
    if row["kind"] == "doctest":
        ok_kind = lambda info: info in ("", "rust")
    elif re.fullmatch(r"compile_fail,E\d{4}", row["kind"]):
        ok_kind = lambda info, kind=row["kind"]: info == kind
    else:
        errors.append(f"{label}: unsupported kind {row['kind']!r}")
        continue
    found = False
    any_item = False
    for blocks in attached_doc_blocks(lines, row["item"]):
        any_item = True
        for info, body in blocks:
            if ok_kind(info) and re.search(r"//\s*" + re.escape(row["marker"]) + r"\b", body):
                if "fss_core::" not in body and "fss_reference::" not in body:
                    errors.append(f"{label}: doctest does not exercise real fss types")
                found = True
    if not any_item:
        errors.append(f"{label}: item {row['item']} not declared in {path}")
    elif not found:
        errors.append(f"{label}: no `{row['kind']}` doctest carrying the marker is attached to {row['item']} in {path}")

if errors:
    for error in errors:
        print(f"[FAIL] {error}")
    sys.exit(1)
print(f"[PASS] ADR-0001 contract maps {len(invariants)} invariants to {len(rows)} real doctest/test rows")
PY
}

policy_lane() {
  run policy python3 scripts/check-policy.py --skip-manifest
  run schema-validate python3 scripts/schema_validate.py
  run slo-validate python3 scripts/slo_validate.py
  run architecture-registry-consistency python3 scripts/architecture_registry_consistency.py
  run manifest-audit python3 scripts/manifest_audit.py
  run stable-id-audit python3 scripts/stable_id_audit.py
  run seed-requirements python3 scripts/seed_requirement_checker.py
  run dependency-audit python3 scripts/dependency_audit.py
  run dep-inv-002 python3 scripts/dep_inv_002_one_shipping_language_verifier.py verify \
    --authority local-qualification --bundle-dir "$RECEIPT_DIR/dep-inv-002" --surface cli
  run dep-inv-002-verify python3 scripts/dep_inv_002_one_shipping_language_verifier.py \
    verify-bundle "$RECEIPT_DIR/dep-inv-002" --require-live
  run lab-oracle-absence python3 scripts/lab_oracle_absence.py
  run foreign-model-runtime-absence python3 scripts/foreign_model_runtime_absence.py
  run production-absence-gate-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_production_absence_gates.py
  run workflow-action-pins-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_workflow_action_pins.py
  run workflow-yaml-portable-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_workflow_yaml_portable.py
  run capacity-check-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_capacity_check.py
  run netseal-selftest-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_netseal_selftest.py
  run traceability-matrix python3 scripts/traceability_matrix.py
  run traceability-matrix-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_traceability_matrix.py
  run schema-validate-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_schema_validate.py
  run slo-validate-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_slo_validate.py
  run slo-cost-consistency-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_slo_operation_cost_consistency.py
  run architecture-registry-consistency-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_architecture_registry_consistency.py
  run manifest-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_manifest_audit.py
  run tree-admission-check python3 scripts/tree_admission_check.py --root "$ROOT" --emit-repro-dir "$RECEIPT_DIR/repro-pack" --json
  run tree-provenance-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_rc_t82_tree_provenance.py
  run sheaf-h1-audit python3 scripts/sheaf_audit.py --root "$ROOT" --report "$RECEIPT_DIR/sheaf_obstructions.json" --json
  run sheaf-h1-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_rc_t92_sheaf_and_interference.py
  run stable-id-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_stable_id_audit.py
  run seed-requirements-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_seed_requirement_checker.py
  run dependency-dag-checker python3 scripts/dependency_dag_checker.py
  run dependency-dag-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_dependency_dag_checker.py
  run claim-proof-bundle-checker python3 scripts/claim_proof_bundle_checker.py
  run no-zero-cargo-theater python3 scripts/no_zero_cargo_theater_checker.py
  run secret-leak-scan-tests python3 -B tests/test_secret_leak_scan.py
  run no-zero-cargo-theater-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_no_zero_cargo_theater.py
  run claim-proof-bundle-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_claim_proof_bundle_checker.py
  run unsafe-prohibition-checker python3 scripts/unsafe_prohibition_checker.py
  run unsafe-prohibition-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_unsafe_prohibition_checker.py
  run dependency-closure-scanner python3 scripts/dependency_closure_scanner.py --allow-unresolved-runtime
  run dependency-closure-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_dependency_closure_scanner.py
  run semantic-plane-checker python3 scripts/semantic_plane_checker.py
  run semantic-plane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_semantic_plane_checker.py
  semantic_plane_doctest_map
  run asupersync-concurrency-guard python3 scripts/asupersync_concurrency_guard.py
  run asupersync-concurrency-guard-selftest python3 scripts/asupersync_concurrency_guard.py --self-test
  run standards-first-adapter-checker python3 scripts/standards_first_adapter_checker.py
  run standards-first-adapter-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_standards_first_adapter_checker.py
  run release-artifact-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_release_artifacts.py
  run release-publication-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_release_publication.py
  run github-unavailable-release-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_fss_194_github_unavailable_release.py
  run fss-118-lab-differential-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_fss_118_ffmpeg_lab_differential.py
  run ql-custody-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_custody_lane.py
  run ql-reference-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_reference_lane.py
  run ql-security-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_security_lane.py
  run ql-perf-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_perf_lane.py
  run ql-agent-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_agent_lane.py
  run ql-threat-lane-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_ql_threat_lane.py
  run rc-t14-synthetic-controls python3 -B -m unittest discover -s tests -p test_rc_t14_smoke.py
  run robot-docs python3 scripts/robot_docs_checker.py
  run robot-docs-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_robot_docs.py
  run json-instance-validate-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_json_instance_validate.py
  # Machine-registry semantic checkers & contract suites (zero-cargo, zero-network):
  run agent-abstraction-checker python3 scripts/agent_abstraction_checker.py
  run agent-abstraction-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_agent_abstraction_checker.py
  run agent-hydration-profile-checker python3 scripts/agent_hydration_profile_checker.py
  run agent-hydration-profile-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_agent_hydration_profile_checker.py
  run media-hydration-profile-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_media_hydration_profile_checker.py
  run agent-operation-registry-checker python3 scripts/agent_operation_registry_checker.py
  run agent-operation-registry-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_agent_operation_registry_checker.py
  run capability-registry-checker python3 scripts/capability_registry_checker.py
  run capability-registry-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_capability_registry_checker.py
  run dependency-registry-checker python3 scripts/dependency_registry_checker.py
  run dependency-registry-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_dependency_registry_checker.py
  run device-adapter-checker python3 scripts/device_adapter_checker.py
  run device-adapter-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_device_adapter_checker.py
  run frozen-registry-checker python3 scripts/frozen_registry_checker.py
  run frozen-registry-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_frozen_registry_checker.py
  run knowledge-state-checker python3 scripts/knowledge_state_checker.py
  run knowledge-state-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_knowledge_state_checker.py
  run operation-crosswalk-checker python3 scripts/operation_crosswalk_checker.py
  run operation-crosswalk-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_operation_crosswalk_checker.py
  run provenance-registry-checker python3 scripts/provenance_registry_checker.py
  run provenance-registry-checker-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_provenance_registry_checker.py
  run claims-table-consistency-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_claims_table_consistency.py
  run contributing-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_contributing_contract.py
  run evidence-label-validator-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_evidence_label_validator.py
  run negative-evidence-doc-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_negative_evidence_doc_contract.py
  run negative-evidence-report-schema-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_negative_evidence_report_schema.py
  run pr-template-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_pr_template_contract.py
  run qualification-receipt-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_qualification_receipt.py
  run references-doc-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_references_doc_contract.py
  run roadmap-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_roadmap_contract.py
  run target-matrix-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_target_matrix.py
  run tracker-ignore-policy-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_tracker_ignore_policy.py
  # Core offline contract, policy, schema, and bridge suites (zero-cargo, zero-network):
  run beads-mark-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_beads_mark.py
  run dep-aud-errors-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_dep_aud_errors.py
  run fss-mcp-bridge-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_fss_mcp_bridge.py
  run generate-manifest-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_generate_manifest.py
  run hydration-transcript-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_hydration_transcript.py
  run cli-packaging-tests python3 -B tests/test_cli_packaging.py
  run cargo-selection-tests python3 -B tests/test_cargo_selection.py
  run daemon-soak-tests python3 -B tests/test_soak_live_daemon.py
  run owner-session-preflight-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_owner_session_preflight.py
  run perf-ledger-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_perf_ledger_contract.py
  run pricing-reference-contract-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_pricing_reference_contract.py
  run site-unifi-schema-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_site_unifi_schema.py
  run toolchain-probe-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_toolchain_probe.py
  # CAP- e2e harness (fss-2h5zq.1/.2): planted negatives for lib.sh and the parent runner (stub
  # rch only, no cargo or network), the cap-script trap-bypass lint, the validator tests, and the
  # harness self-test judged by scripts/e2e/run.sh from its log rather than its exit status.
  run e2e-harness-fail-closed-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_lib_fail_closed.py
  run e2e-harness-self-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_lib.py
  run e2e-validate-log-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_validate_log.py
  run e2e-supervised-child-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_supervised_child.py
  run e2e-cap-exec-scalar-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_exec_scalar.py
  run e2e-cap-fixtures-h264-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_fixtures_h264.py
  run e2e-cap-fixtures-jpeg-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_fixtures_jpeg.py
  run e2e-cap-fixtures-rtsp-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_fixtures_rtsp.py
  run e2e-cap-ingest-annexb-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_ingest_annexb.py
  run e2e-cap-ingest-mjpeg-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_ingest_mjpeg.py
  run e2e-cap-inspect-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_inspect.py
  run e2e-cap-twin-localization-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_e2e_cap_twin_localization.py
  run qualify-lane-wiring-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_qualify_lane_wiring.py
  run e2e-selftest-via-runner env FSS_E2E_LOG_DIR="$RECEIPT_DIR/e2e-logs" bash scripts/e2e/run.sh scripts/e2e/selftest.sh
  run diff-check git diff --check
  run shell-syntax bash -n scripts/qualify.sh scripts/release_qualify.sh scripts/publish_to_github.sh \
    scripts/e2e/run.sh scripts/e2e/lib.sh scripts/e2e/selftest.sh \
    scripts/e2e/cap_decode_jpeg.sh scripts/e2e/cap_decode_receipt.sh scripts/e2e/cap_doctor.sh \
    scripts/e2e/cap_exec_activity_package.sh scripts/e2e/cap_exec_lab_scenario.sh scripts/e2e/cap_exec_receipt.sh \
    scripts/e2e/cap_exec_scalar.sh scripts/e2e/cap_fixtures_h264.sh scripts/e2e/cap_fixtures_jpeg.sh \
    scripts/e2e/cap_fixtures_rtsp.sh scripts/e2e/cap_geometry_visibility.sh scripts/e2e/cap_ingest_annexb.sh \
    scripts/e2e/cap_ingest_file_session.sh scripts/e2e/cap_ingest_mjpeg.sh scripts/e2e/cap_ingest_rtp_continuity.sh \
    scripts/e2e/cap_ingest_rtpdump.sh scripts/e2e/cap_inspect.sh scripts/e2e/cap_lab_crash_matrix.sh \
    scripts/e2e/cap_lab_decode.sh scripts/e2e/cap_lab_geometry.sh scripts/e2e/cap_lab_ingest.sh \
    scripts/e2e/cap_lab_no_private_stack.sh scripts/e2e/cap_lab_real_crates.sh scripts/e2e/cap_lab_rtsp_ingest.sh \
    scripts/e2e/cap_pipeline.sh scripts/e2e/cap_reference_deployment.sh scripts/e2e/cap_rtsp_parser.sh \
    scripts/e2e/cap_status.sh scripts/e2e/cap_twin_localization.sh \
    scripts/e2e/doc_039_mechanical_sympathy_doctrine.sh \
    scripts/e2e/doc_041_media_derivative_receipt.sh scripts/e2e/doc_049_bocpd_regime_monitor.sh \
    scripts/e2e/doc_052_media_delivery_decision_card.sh scripts/e2e/doc_054_frame_pyramid_tiling.sh \
    scripts/e2e/fss_035_backup_restore_manifest.sh scripts/e2e/fss_053_media_probe.sh \
    scripts/e2e/fss_054_pure_rust_decode_engine.sh scripts/e2e/fss_055_encode_rendition_kernels.sh \
    scripts/e2e/fss_056_keyframe_chunker.sh scripts/e2e/fss_057_preview_fanout.sh \
    scripts/e2e/fss_058_buffer_accounting.sh \
    scripts/e2e/fss_060_decode_timestamp_oracle.sh scripts/e2e/fss_064_multipart_idempotency.sh \
    scripts/e2e/fss_068_incident_retrieval.sh scripts/e2e/fss_069_restore_fault_matrix.sh \
    scripts/e2e/fss_115_fragmented_mp4_cmaf.sh scripts/e2e/fss_117_mjpeg_vertical_slice.sh \
    scripts/e2e/fss_118_ffmpeg_lab_differential.sh \
    scripts/e2e/fss_119_frame_pool.sh scripts/e2e/fss_120_source_to_tensor_lineage.sh \
    scripts/e2e/fss_121_media_pressure_ladder.sh \
    scripts/e2e/fss_124_h264_profile_decoder.sh scripts/e2e/fss_125_malformed_corpus_minimizer.sh \
    scripts/e2e/fss_141_kernel_dispatch_receipts.sh scripts/e2e/fss_142_packed_tiled_matrix_kernels.sh \
    scripts/e2e/fss_143_preprocess_postprocess_fusion.sh scripts/e2e/fss_150_thermal_pressure_scheduler.sh \
    scripts/e2e/fss_192_release_publication.sh scripts/e2e/fss_194_github_unavailable_release.sh \
    scripts/e2e/fss_195_claim_evaluator.sh scripts/e2e/fss_241_contract_basis.sh \
    scripts/e2e/model_invariants_proof.sh \
    scripts/e2e/test_media_malformed_001.sh scripts/e2e/test_model_host_001.sh \
    scripts/e2e/test_schedule_001.sh scripts/e2e/typed_universes_publication.sh \
    scripts/e2e/xfer_invariants_proof.sh \
    scripts/lanes/adapter.sh scripts/lanes/agent.sh scripts/lanes/archive.sh \
    scripts/lanes/custody.sh scripts/lanes/geometry.sh scripts/lanes/lab.sh \
    scripts/lanes/media.sh scripts/lanes/model.sh scripts/lanes/privacy.sh \
    scripts/lanes/security.sh scripts/lanes/threat.sh scripts/lanes/perf.sh \
    scripts/lanes/reference.sh scripts/lanes/scale_benchmark.sh scripts/lanes/macos_parity.sh \
    scripts/lanes/native.sh scripts/lanes/linux_native.sh scripts/lanes/macos_native.sh \
    scripts/lanes/windows_native.sh scripts/lanes/formal.sh
  run python-syntax env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 -m py_compile \
    scripts/check-policy.py scripts/dependency_audit.py scripts/manifest_audit.py scripts/stable_id_audit.py \
    scripts/tree_admission_check.py scripts/package_cli.py scripts/sheaf_audit.py \
    scripts/schema_validate.py scripts/slo_validate.py scripts/architecture_registry_consistency.py \
    scripts/dependency_dag_checker.py scripts/claim_proof_bundle_checker.py scripts/unsafe_prohibition_checker.py \
    scripts/dependency_closure_scanner.py scripts/semantic_plane_checker.py scripts/qualification_receipt.py \
    scripts/standards_first_adapter_checker.py scripts/generate_robot_docs.py scripts/robot_docs_checker.py \
    scripts/asupersync_concurrency_guard.py scripts/verify_website_showcase.py scripts/soak_live_daemon.py \
    scripts/generate-manifest.py scripts/release_artifacts.py scripts/release_publication.py \
    scripts/offline_github_unavailable_drill.py scripts/json_instance_validate.py \
    scripts/lab/ffmpeg_media_differential.py \
    scripts/lab_oracle_absence.py scripts/foreign_model_runtime_absence.py \
    scripts/capacity_check.py scripts/netseal_selftest.py \
    scripts/no_zero_cargo_theater_checker.py scripts/ql_formal_lane.py \
    scripts/rust_qual_exec.py scripts/secret_leak_scan.py \
    scripts/agent_abstraction_checker.py scripts/agent_hydration_profile_checker.py \
    scripts/media_hydration_profile_checker.py \
    scripts/agent_operation_registry_checker.py scripts/capability_registry_checker.py \
    scripts/dependency_registry_checker.py scripts/device_adapter_checker.py \
    scripts/evidence_label_validator.py scripts/frozen_registry_checker.py \
    scripts/knowledge_state_checker.py scripts/operation_crosswalk_checker.py \
    scripts/provenance_registry_checker.py scripts/target_matrix.py \
    scripts/e2e/validate_log.py scripts/e2e/runner_verdict.py scripts/e2e/supervised_child.py \
    scripts/e2e/rc_t14_smoke.py scripts/lanes/verify_test_lane.py tests/test_rc_t14_smoke.py \
    tests/test_e2e_lib.py tests/test_e2e_lib_fail_closed.py tests/test_e2e_validate_log.py \
    tests/test_supervised_child.py tests/test_qualify_lane_wiring.py \
    tests/test_e2e_cap_exec_scalar.py tests/test_e2e_cap_fixtures_h264.py \
    tests/test_e2e_cap_fixtures_jpeg.py tests/test_e2e_cap_fixtures_rtsp.py \
    tests/test_e2e_cap_ingest_annexb.py \
    tests/test_e2e_cap_ingest_mjpeg.py tests/test_e2e_cap_inspect.py \
    tests/test_e2e_cap_twin_localization.py \
    tests/test_agent_abstraction_checker.py tests/test_agent_hydration_profile_checker.py \
    tests/test_media_hydration_profile_checker.py \
    tests/test_agent_operation_registry_checker.py tests/test_capability_registry_checker.py \
    tests/test_claims_table_consistency.py tests/test_contributing_contract.py \
    tests/test_dependency_registry_checker.py tests/test_device_adapter_checker.py \
    tests/test_evidence_label_validator.py tests/test_frozen_registry_checker.py \
    tests/test_knowledge_state_checker.py tests/test_negative_evidence_doc_contract.py \
    tests/test_negative_evidence_report_schema.py tests/test_operation_crosswalk_checker.py \
    tests/test_pr_template_contract.py tests/test_provenance_registry_checker.py \
    tests/test_qualification_receipt.py tests/test_references_doc_contract.py \
    tests/test_roadmap_contract.py tests/test_target_matrix.py \
    tests/test_tracker_ignore_policy.py \
    tests/test_beads_mark.py tests/test_dep_aud_errors.py \
    tests/test_fss_mcp_bridge.py tests/test_generate_manifest.py \
    tests/test_hydration_transcript.py tests/test_owner_session_preflight.py \
    tests/test_perf_ledger_contract.py tests/test_pricing_reference_contract.py \
    tests/test_site_unifi_schema.py tests/test_toolchain_probe.py \
    tests/test_production_absence_gates.py tests/test_workflow_action_pins.py \
    tests/test_workflow_yaml_portable.py tests/test_capacity_check.py tests/test_netseal_selftest.py \
    tests/test_manifest_audit.py tests/test_stable_id_audit.py tests/test_release_artifacts.py \
    tests/test_rc_t82_tree_provenance.py \
    tests/test_release_publication.py tests/test_fss_194_github_unavailable_release.py \
    tests/test_fss_118_ffmpeg_lab_differential.py \
    tests/test_ql_agent_lane.py tests/test_ql_archive_lane.py tests/test_ql_custody_lane.py \
    tests/test_ql_geometry_lane.py tests/test_ql_media_lane.py tests/test_ql_model_lane.py \
    tests/test_ql_perf_lane.py tests/test_ql_privacy_lane.py \
    tests/test_ql_reference_lane.py tests/test_ql_security_lane.py tests/test_ql_threat_lane.py \
    tests/test_schema_validate.py tests/test_slo_validate.py tests/test_slo_operation_cost_consistency.py \
    tests/test_architecture_registry_consistency.py tests/test_dependency_dag_checker.py \
    tests/test_claim_proof_bundle_checker.py tests/test_unsafe_prohibition_checker.py \
    tests/test_dependency_closure_scanner.py tests/test_semantic_plane_checker.py \
    tests/test_standards_first_adapter_checker.py tests/test_robot_docs.py tests/test_json_instance_validate.py
  if [[ "$LANE" != policy ]]; then
    run cargo-directories python3 "$ROOT/scripts/capacity_check.py" --verify-cargo "$QUALIFY_TARGET_DIR"
  fi
}

docs_lane() {
  run docs-policy python3 scripts/check-policy.py --skip-manifest
  run docs-slo-validate python3 scripts/slo_validate.py
  run docs-manifest-audit python3 scripts/manifest_audit.py
  run docs-stable-id-audit python3 scripts/stable_id_audit.py
  run docs-robot-docs python3 scripts/robot_docs_checker.py
  run docs-robot-docs-tests env PYTHONPYCACHEPREFIX="$RECEIPT_DIR/pycache" python3 tests/test_robot_docs.py
}

bind_rust_source() {
  local k v
  # Record and drain the complete admission before exporting any build identity.
  # A Git-free snapshot must never inherit a caller's revision or tree.
  unset FSS_BUILD_GIT_COMMIT FSS_BUILD_GIT_TREE FSS_BUILD_SOURCE_MODE
  unset FSS_BUILD_MANIFEST_ROOT FSS_BUILD_CLEAN_TREE FSS_BUILD_ADMISSION_DIGEST
  if [[ "$1" == claim && "$entry_source" == "$unbound_source" ]]; then
    # Diagnostic-only claim lanes may still build from a dirty checkout.
    # Even there explicitly replace any inherited clean source identity.
    run rust-source-binding python3 "$ROOT/scripts/tree_admission_check.py" --root "$ROOT" --emit-env
  else
    run rust-source-binding python3 "$ROOT/scripts/tree_admission_check.py" --root "$ROOT" --require-clean --emit-env
  fi
  while IFS='=' read -r k v; do
    case "$k" in
      FSS_BUILD_GIT_COMMIT|FSS_BUILD_GIT_TREE|FSS_BUILD_SOURCE_MODE|FSS_BUILD_MANIFEST_ROOT|FSS_BUILD_CLEAN_TREE|FSS_BUILD_ADMISSION_DIGEST)
        export "$k=$v" ;;
      *) printf 'unexpected output in Rust source binding\n' >&2; return 1 ;;
    esac
  done < "$RECEIPT_DIR/rust-source-binding.log"
  if [[ "$1" == claim && "$entry_source" == "$unbound_source" && "$FSS_BUILD_CLEAN_TREE" == false ]]; then
    [[ -n "$FSS_BUILD_ADMISSION_DIGEST" ]] || return 1
    return 0
  fi
  [[ "${FSS_BUILD_CLEAN_TREE:-}" == true && -n "${FSS_BUILD_MANIFEST_ROOT:-}" && -n "${FSS_BUILD_ADMISSION_DIGEST:-}" ]] || return 1
  case "${FSS_BUILD_SOURCE_MODE:-}" in
    git_checkout) [[ -n "${FSS_BUILD_GIT_COMMIT:-}" && -n "${FSS_BUILD_GIT_TREE:-}" ]] || return 1 ;;
    archive_snapshot) [[ -z "${FSS_BUILD_GIT_COMMIT:-}" && -z "${FSS_BUILD_GIT_TREE:-}" ]] || return 1 ;;
    *) return 1 ;;
  esac
}

rust_lane() {
  local toolchain
  toolchain="$(pinned_toolchain)"
  bind_rust_source rust
  local -a target_flag=(--target-dir "$QUALIFY_TARGET_DIR")
  run rustup-present bash -c 'command -v rustup >/dev/null 2>&1'
  run rustc-version rustup run "$toolchain" rustc -Vv
  run cargo-version rustup run "$toolchain" cargo --offline -V
  run metadata rustup run "$toolchain" cargo metadata --locked --offline --format-version 1
  run fmt rustup run "$toolchain" cargo --offline fmt --all --check
  run check rustup run "$toolchain" cargo check --locked --offline --workspace --all-targets "${target_flag[@]}"
  run clippy rustup run "$toolchain" cargo clippy --locked --offline --workspace --all-targets "${target_flag[@]}" -- -D warnings
  run test rustup run "$toolchain" cargo test --locked --offline --workspace --all-targets "${target_flag[@]}"
  run installed-cli bash -o pipefail -c '"$@" | python3 -B tests/test_cli_packaging.py --cargo' installed-cli \
    rustup run "$toolchain" cargo build --locked --offline -p fss-cli -p fss-daemon --bins \
    --message-format=json-render-diagnostics "${target_flag[@]}"
  run contract-property-family rustup run "$toolchain" cargo test --locked --offline -p fss-core --test contract_property_family "${target_flag[@]}" -- --nocapture
  run doctest rustup run "$toolchain" cargo test --locked --offline --workspace --doc "${target_flag[@]}"
}

claim_lane() {
  local script_stem="${LANE//-/_}"
  local script="$ROOT/scripts/lanes/${script_stem}.sh"
  policy_lane
  if [[ ! -x "$script" ]]; then
    printf 'qualification lane %s is specified but not implemented: %s is absent\n' "$LANE" "$script" >&2
    final_status="failed"
    return 2
  fi
  bind_rust_source claim
  local lane_bundle_dir="$RECEIPT_DIR/lane-bundle-${script_stem}"
  mkdir -p "$lane_bundle_dir"
  local env_var="FSS_${script_stem^^}_BUNDLE_DIR"
  if [[ -z "${!env_var:-}" ]]; then
    export "$env_var=$lane_bundle_dir"
  fi
  case "$LANE" in
    scale-benchmark|macos-parity)
      export "$env_var=$lane_bundle_dir"
      run "$LANE" "$script"
      ;;
    native|linux-native|macos-native|windows-native)
      # Always retain the exact bundle verified by this run, even if the
      # parent environment names another direct-invocation output directory.
      export "$env_var=$lane_bundle_dir"
      run "$LANE" "$script"
      run "$LANE-verify" python3 scripts/ql_native_lane.py verify-bundle \
        --lane-id "$native_lane_id" --bundle-dir "$lane_bundle_dir" --require-live-native-host
      ;;
    agent|threat|privacy|media|model|geometry|archive)
      local lane_dir="$RECEIPT_DIR/lane-receipt-${script_stem}"
      run "$LANE" "$script" --receipt-dir "$lane_dir"
      run "$LANE-verify" "$script" --verify-receipt "$lane_dir/${script_stem}-receipt.json"
      ;;
    custody|perf|reference|security)
      run "$LANE" "$script" --receipt-dir "$RECEIPT_DIR/lane-receipt-${script_stem}"
      ;;
    *)
      run "$LANE" "$script"
      ;;
  esac
}

clean_tree_lane() {
  run git-clean bash -c 'test -z "$(git status --porcelain --untracked-files=all)"'
  run tree-admission-clean python3 scripts/tree_admission_check.py --root "$ROOT" --require-git-clean --emit-repro-dir "$RECEIPT_DIR/repro-pack" --json
  run lock-present test -f Cargo.lock
}

# Bind the tree to one resolved commit. An export may inherit a parent's Git
# directory or an index for a different revision. Neither identifies its bytes.
qualification_source() {
  local top commit tree changes
  top="$(git rev-parse --show-toplevel 2>/dev/null)" || return 1
  [[ "$top" -ef "$ROOT" ]] || return 1
  commit="$(git rev-parse --verify 'HEAD^{commit}' 2>/dev/null)" || return 1
  tree="$(git rev-parse --verify "$commit^{tree}" 2>/dev/null)" || return 1
  changes="$(git --no-optional-locks status --porcelain --untracked-files=normal --ignore-submodules=none)" || return 1
  [[ -z "$changes" && "$(git rev-parse --verify HEAD 2>/dev/null)" == "$commit" ]] || return 1
  printf 'git:%s git-tree:%s\n' "$commit" "$tree"
}

unbound_source="git:unknown00000000 git-tree:unknown00000000"
entry_source="$(qualification_source)" || entry_source="$unbound_source"

finalize() {
  local rc=$?
  trap - EXIT
  set +e
  ((rc == 0)) || final_status="failed"
  local finished_ns source_commit source_tree sibling_digest host_digest toolchain target manifest_root
  finished_ns="$(python3 - <<'PY'
import time
print(time.time_ns())
PY
)"
  read -r source_commit source_tree <<< "$entry_source"
    if [[ -n "${FSS_DSR_SIBLING_CLOSURE_DIGEST:-}" ]]; then
      sibling_digest="$FSS_DSR_SIBLING_CLOSURE_DIGEST"
    else
      sibling_digest="$(python3 "$ROOT/scripts/sibling_closure.py" "$ROOT")"
    fi
  host_digest="sha256:$(python3 - <<'PY'
import hashlib
import os
import platform
value="|".join([platform.node(), platform.platform(), platform.machine(), os.environ.get("FSS_DSR_HOST_ID", "")])
print(hashlib.sha256(value.encode()).hexdigest())
PY
)"
  toolchain="$(pinned_toolchain 2>/dev/null || printf unavailable)"
  target="${FSS_TARGET_TRIPLE:-${CARGO_BUILD_TARGET:-$(uname -s 2>/dev/null || printf unknown)-$(uname -m 2>/dev/null || printf unknown)}}"
  manifest_root="$(python3 scripts/manifest_audit.py 2>/dev/null | sed -n 's/^effectiveRoot=//p' | head -1)"
  [[ -n "$manifest_root" ]] || manifest_root="unavailable"

  local exit_source
  exit_source="$(qualification_source)" || exit_source="$unbound_source"
  if [[ "$entry_source" != "$exit_source" ]]; then
    printf 'qualification source changed from %s to %s. Rerun on a frozen snapshot.\n' "$entry_source" "$exit_source" >&2
    final_status="failed"
    ((rc != 0)) || rc=1
  elif [[ "$entry_source" == "$unbound_source" ]]; then
    printf 'no clean Git source binding. Diagnostic results only.\n' >&2
    case "${LANE:-}" in
      native|linux-native|macos-native|windows-native|release|release-preflight)
        final_status="failed"
        ((rc != 0)) || rc=1
        ;;
      *)
        if [[ -n "${native_lane_id:-}" ]]; then
          final_status="failed"
          ((rc != 0)) || rc=1
        fi
        ;;
    esac
  fi
  if ((WRITE_RECEIPT)); then
    local receipt_path="$RECEIPT_DIR/qualification-receipt.json" receipt_status writer_rc
    receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
      --output "$receipt_path" --records "$records" --lane "$LANE" \
      --source-commit "$source_commit" --source-tree "$source_tree" \
      --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
      --toolchain "$toolchain" --target "$target" \
      --started-ns "$started_ns" --finished-ns "$finished_ns" \
      --status "$final_status" --manifest-root "$manifest_root" \
      --cargo-lock "$ROOT/Cargo.lock")"
    writer_rc=$?
    if ((writer_rc == 0)) && [[ -f "$receipt_path" ]]; then
      printf 'qualification receipt: %s\n' "$receipt_path" >&2
      # A malformed command record downgrades the receipt; the run must not exit 0 behind it.
      [[ "$receipt_status" == passed ]] || ((rc != 0)) || rc=1
    else
      printf 'qualification receipt NOT written (writer exit %s): %s\n' "$writer_rc" "$receipt_path" >&2
      ((rc != 0)) || rc=1
    fi
  fi
  cleanup_rustc_wrapper
  exit "$rc"
}
trap finalize EXIT

# Host capacity preflight (fss-x4a.26.6, FSS-186): disk pressure mid-lane
# corrupts evidence and builds. Typed states: sufficient passes; unavailable
# (no capacity authority on this host) passes with the unproven state recorded
# in the step log/receipt — never silently treated as proven; insufficient
# (pressure) or error fails the lane closed with reclaim guidance.
capacity_preflight() {
  local need="${FSS_CAPACITY_NEED_BYTES:-10737418240}"
  local selected="${QUALIFY_TARGET_DIR:-${FSS_CAPACITY_PATH:-target}}"
  [[ "$selected" == /* ]] || selected="$ROOT/$selected"
  mkdir -p -- "$selected"
  # A trailing sentinel keeps command substitution from trimming path bytes.
  QUALIFY_TARGET_DIR="$(cd -P -- "$selected" && printf '%s.' "$PWD")"
  QUALIFY_TARGET_DIR="${QUALIFY_TARGET_DIR%.}"
  export FSS_CAPACITY_PATH="$QUALIFY_TARGET_DIR"
  export FSS_QUALIFY_TARGET_DIR="$QUALIFY_TARGET_DIR"
  run capacity-preflight python3 "$ROOT/scripts/capacity_check.py" --qualification "$need" "$QUALIFY_TARGET_DIR"
  # env applies these assignments after removing the caller's Cargo overrides.
  # Nested lanes, metadata and cargo-fmt must share the checked directory.
  SCRUB_FLAGS+=("CARGO_TARGET_DIR=$QUALIFY_TARGET_DIR" "CARGO_BUILD_BUILD_DIR=$QUALIFY_TARGET_DIR")
}

run netseal python3 "$ROOT/scripts/netseal_selftest.py"
capacity_preflight

run_sub_lane() {
  local sub="$1"
  local stem="${sub//-/_}"
  local script="$ROOT/scripts/lanes/${stem}.sh"
  local bdir="$RECEIPT_DIR/lane-bundle-${stem}"
  mkdir -p "$bdir"
  local env_var="FSS_${stem^^}_BUNDLE_DIR"
  export "$env_var=$bdir"
  export FSS_LANE_EXECUTE_CARGO="${FSS_LANE_EXECUTE_CARGO:-1}"
  export FSS_NATIVE_EXECUTE_CARGO="${FSS_NATIVE_EXECUTE_CARGO:-1}"
  run "lane-${sub}" bash "$script"
}

case "$LANE" in
  policy) policy_lane ;;
  docs) docs_lane ;;
  rust) policy_lane; rust_lane ;;
  full)
    policy_lane
    rust_lane
    run_sub_lane lab
    run_sub_lane media
    run_sub_lane archive
    run_sub_lane privacy
    run_sub_lane scale-benchmark
    ;;
  reference|lab|adapter|media|archive|model|geometry|threat|agent|privacy|security|custody|perf|scale-benchmark|macos-parity|native|linux-native|macos-native|windows-native|formal) claim_lane ;;
  release-preflight) policy_lane; clean_tree_lane; rust_lane ;;
  release)
    policy_lane
    rust_lane
    run_sub_lane lab
    run_sub_lane media
    run_sub_lane archive
    run_sub_lane privacy
    run_sub_lane scale-benchmark
    run_sub_lane native
    clean_tree_lane
    ;;
  *) printf 'unknown qualification lane: %s\n' "$LANE" >&2; exit 4 ;;
esac
printf 'qualification lane %s completed\n' "$LANE" >&2
