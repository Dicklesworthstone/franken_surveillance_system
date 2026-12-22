#!/usr/bin/env bash
# RC-T44 — Independent bounded, noninteractive proof runner & standalone verifier for RC-51
# (`fss-rc-bridge-epic-tzu2o.82` / `.83`: observer window compatibility on one immutable revision).
#
# Usage:
#   scripts/e2e/rc_t44_contract.sh [git-ref] [--out-dir DIR]
#   scripts/e2e/rc_t44_contract.sh --verify <out-dir>
#
# Environment overrides:
#   FSS_RC_T44_OUT_DIR        Fresh output directory for retained redacted JSONL + logs
#   FSS_E2E_TARGET_DIR        Cargo target directory for disposable archive builds
#   CARGO_BUILD_JOBS          Positive Cargo concurrency limit (default: 8)
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERIFY_DIR=""
GIT_REF="HEAD"
OUT_DIR_ARG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --verify)
      VERIFY_DIR="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR_ARG="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,13p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

verify_bundle() {
  local dir="$1"
  python3 -B - "$dir" <<'PY'
import hashlib
import json
import pathlib
import re
import sys

out_dir = pathlib.Path(sys.argv[1])
jsonl_path = out_dir / "rc_t44_attempts.jsonl"
if not jsonl_path.is_file():
    sys.exit(f"ERR-RC-T44-MISSING-LOG: missing {jsonl_path}")

required_cases = {
    "archive_policy_and_manifest": "pass",
    "registry_negative_mutations": "pass",
    "rust_reference_observer_and_report_catalog": "pass",
    "rust_cli_mcp_report_catalog_run1": "pass",
    "rust_cli_mcp_report_catalog_run2_deterministic": "pass",
}
required_fields = (
    "bead_id",
    "source_digest",
    "executable_digest",
    "seed",
    "input_scope",
    "anchor",
    "case",
    "expected_status",
    "observed_status",
    "error_code",
    "elapsed_ms",
    "bytes",
    "peak_memory_kib",
    "cancelled",
    "unresolved_obligations",
    "proof_digest",
)
secret_patterns = (
    re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    re.compile(r"(?i)authorization:\s*bearer\s+\S+"),
    re.compile(r"rtsp://[^/\s:@]+:[^/\s@]+@"),
)

rows = []
for lineno, raw in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
    if not raw.strip():
        continue
    try:
        rec = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.exit(f"ERR-RC-T44-BAD-JSON: line {lineno}: {exc}")
    for key in required_fields:
        if key not in rec:
            sys.exit(f"ERR-RC-T44-MISSING-FIELD: line {lineno} missing {key}")
    if rec["bead_id"] != "RC-T44":
        sys.exit(f"ERR-RC-T44-BAD-BEAD: line {lineno} bead_id={rec['bead_id']!r}")
    if rec["cancelled"] is not False or rec["unresolved_obligations"] != 0:
        sys.exit(f"ERR-RC-T44-UNRESOLVED: line {lineno} case={rec['case']}")
    log_path = out_dir / f"{rec['case']}.log"
    if not log_path.is_file():
        sys.exit(f"ERR-RC-T44-MISSING-CASE-LOG: {log_path}")
    log_bytes = log_path.read_bytes()
    actual_digest = "sha256:" + hashlib.sha256(log_bytes).hexdigest()
    if actual_digest != rec["proof_digest"]:
        sys.exit(
            f"ERR-RC-T44-DIGEST-MISMATCH: {rec['case']} expected {rec['proof_digest']} got {actual_digest}"
        )
    if len(log_bytes) != rec["bytes"]:
        sys.exit(
            f"ERR-RC-T44-BYTES-MISMATCH: {rec['case']} expected {rec['bytes']} got {len(log_bytes)}"
        )
    text = log_bytes.decode("utf-8", errors="replace")
    for pat in secret_patterns:
        if pat.search(text):
            sys.exit(f"ERR-RC-T44-SECRET-LEAK: {rec['case']} matched {pat.pattern}")
    rows.append(rec)

seen = {}
for rec in rows:
    case = rec["case"]
    if case in seen:
        sys.exit(f"ERR-RC-T44-DUPLICATE-CASE: {case}")
    seen[case] = rec

for case, expected in required_cases.items():
    if case not in seen:
        sys.exit(f"ERR-RC-T44-MISSING-CASE: {case}")
    rec = seen[case]
    if rec["expected_status"] != expected or rec["observed_status"] != expected:
        sys.exit(
            f"ERR-RC-T44-STATUS-MISMATCH: {case} expected={expected} "
            f"recorded_expected={rec['expected_status']} observed={rec['observed_status']}"
        )

# Verify deterministic rerun matched identical expected/observed CLI+MCP test sets.
run1_log = (out_dir / "rust_cli_mcp_report_catalog_run1.log").read_text(encoding="utf-8")
run2_log = (out_dir / "rust_cli_mcp_report_catalog_run2_deterministic.log").read_text(encoding="utf-8")
exp1 = [line for line in run1_log.splitlines() if line.startswith("expected fss-cli ")]
exp2 = [line for line in run2_log.splitlines() if line.startswith("expected fss-cli ")]
if not exp1 or exp1 != exp2:
    sys.exit(f"ERR-RC-T44-NONDETERMINISTIC-RERUN: run1={exp1!r} run2={exp2!r}")

ref_log = (out_dir / "rust_reference_observer_and_report_catalog.log").read_text(encoding="utf-8")
for expected_marker in (
    "expected fss-reference test:agent_report_catalog_contract (10):",
    "expected fss-reference test:observer_event_catalog_contract (18):",
    "windowed_history_passes_4096_records_with_one_row_and_hidden_lifecycle_invalidators",
    "original_complete_cursor_bytes_for_both_plan_wordings",
):
    if expected_marker not in ref_log:
        sys.exit(f"ERR-RC-T44-MISSING-ASSERTION: {expected_marker}")

print(f"RC-T44 verifier PASSED: {len(required_cases)} required cases verified in {out_dir}")
PY
}

if [[ -n "$VERIFY_DIR" ]]; then
  verify_bundle "$VERIFY_DIR"
  exit 0
fi

if [[ -n "$OUT_DIR_ARG" ]]; then
  OUT_DIR="$OUT_DIR_ARG"
elif [[ -n "${FSS_RC_T44_OUT_DIR:-}" ]]; then
  OUT_DIR="$FSS_RC_T44_OUT_DIR"
else
  base="$REPO_ROOT/qualification-artifacts/rc-t44"
  mkdir -p "$base"
  OUT_DIR="$(mktemp -d "$base/run.XXXXXXXX")"
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
JSONL_LOG="$OUT_DIR/rc_t44_attempts.jsonl"

# Claim result slot atomically; never append into a reused output directory.
python3 -B - "$JSONL_LOG" <<'PY'
import os
import sys
if os.path.lexists(sys.argv[1]):
    sys.exit(f"ERR-RC-T44-REUSED-OUTPUT: {sys.argv[1]} already exists")
with open(sys.argv[1], "x", encoding="utf-8"):
    pass
PY

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/rc-t44-export.XXXXXX")"
cleanup() {
  if [[ -n "${WORK_TMP:-}" && -d "${WORK_TMP}" ]]; then
    python3 -B - "$WORK_TMP" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
trap cleanup EXIT

EXPORT_DIR="$WORK_TMP/export"
mkdir -p "$EXPORT_DIR"
RESOLVED_COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${GIT_REF}^{commit}")"
RESOLVED_TREE="$(git -C "$REPO_ROOT" rev-parse --verify "${RESOLVED_COMMIT}^{tree}")"
git -C "$REPO_ROOT" --no-replace-objects archive "$RESOLVED_COMMIT" | tar -x -C "$EXPORT_DIR"

JOBS="${CARGO_BUILD_JOBS:-8}"
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || { echo "CARGO_BUILD_JOBS must be positive" >&2; exit 2; }
export CARGO_BUILD_JOBS="$JOBS"
if [[ -n "${FSS_E2E_TARGET_DIR:-}" ]]; then
  export CARGO_TARGET_DIR="$FSS_E2E_TARGET_DIR"
elif [[ -z "${CARGO_TARGET_DIR:-}" && -d /data/cargo-targets ]]; then
  export CARGO_TARGET_DIR="/data/cargo-targets"
fi

TOOLCHAIN="$(python3 -B - "$EXPORT_DIR/rust-toolchain.toml" <<'PY'
import pathlib, sys, tomllib
doc = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
print(doc["toolchain"]["channel"])
PY
)"
SCRIPT_SHA="sha256:$(python3 -B - "$0" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"

run_case() {
  local case_id="$1"
  local input_scope="$2"
  local expected="$3"
  shift 3
  local log_file="$OUT_DIR/${case_id}.log"
  local t0 t1 dur_ms rc observed err_code bytes rss_kib pdig
  t0="$(python3 -B -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_file" 2>&1
  rc=$?
  set -e
  t1="$(python3 -B -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  bytes="$(wc -c < "$log_file" | tr -d ' ')"
  rss_kib="$(python3 -B -c 'import resource; print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)')"
  if ((rc == 0)); then
    observed="pass"
    err_code=""
  else
    observed="fail"
    err_code="exit_${rc}"
  fi
  pdig="sha256:$(python3 -B - "$log_file" <<'PY'
import hashlib, pathlib, sys
print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)"

  python3 -B - "$JSONL_LOG" "git:${RESOLVED_COMMIT}" "$SCRIPT_SHA" "$input_scope" "git-tree:${RESOLVED_TREE}" "$case_id" "$expected" "$observed" "$err_code" "$dur_ms" "$bytes" "$rss_kib" "$pdig" <<'PY'
import json, os, pathlib, sys
(log_p, src_d, exec_d, scope, anchor, case_id, exp, obs, err, ms, nbytes, rss, pdig) = sys.argv[1:14]
rec = {
    "bead_id": "RC-T44",
    "source_digest": src_d,
    "executable_digest": exec_d,
    "seed": 20261221,
    "input_scope": scope,
    "anchor": anchor,
    "case": case_id,
    "expected_status": exp,
    "observed_status": obs,
    "error_code": err,
    "elapsed_ms": int(ms),
    "bytes": int(nbytes),
    "peak_memory_kib": int(rss),
    "cancelled": False,
    "unresolved_obligations": 0,
    "proof_digest": pdig,
}
with pathlib.Path(log_p).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())
PY
  if [[ "$observed" != "$expected" ]]; then
    printf '[FAIL] RC-T44 %s (expected=%s observed=%s rc=%d) — see %s\n' "$case_id" "$expected" "$observed" "$rc" "$log_file" >&2
    return 1
  fi
  printf '[PASS] RC-T44 %s (%dms, %s bytes, %s)\n' "$case_id" "$dur_ms" "$bytes" "$pdig" >&2
}

# Case 1: Clean export policy + layered manifest audit.
run_archive_policy_and_manifest() {
  (
    set -euo pipefail
    cd "$1"
    python3 -B scripts/check-policy.py --skip-manifest
    python3 -B scripts/manifest_audit.py
  )
}
run_case "archive_policy_and_manifest" "git_archive:${RESOLVED_COMMIT}" "pass" \
  run_archive_policy_and_manifest "$EXPORT_DIR"

# Case 2: Disposable negative registry mutations (8 single-row removals, duplicate, wrong owner, constant-count rename).
run_case "registry_negative_mutations" "disposable_registry_copy:${RESOLVED_COMMIT}" "pass" \
  python3 -B - "$EXPORT_DIR" "$WORK_TMP" <<'PY'
import importlib.util
import pathlib
import shutil
import subprocess
import sys

export_dir = pathlib.Path(sys.argv[1])
work_tmp = pathlib.Path(sys.argv[2])
mut_root = work_tmp / "mutated_export"
shutil.copytree(export_dir, mut_root)
reg_path = mut_root / "registries" / "DIGEST_DOMAINS.md"
original = reg_path.read_text(encoding="utf-8")

spec = importlib.util.spec_from_file_location("check_policy", mut_root / "scripts" / "check-policy.py")
mod = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(mut_root / "scripts"))
spec.loader.exec_module(mod)

domains = [
    "fss.agent_report_catalog.observer_window.index.v1",
    "fss.agent_report_catalog.observer_window.index-entry.v1",
    "fss.agent_report_catalog.observer_window.lifecycle.v1",
    "fss.agent_report_catalog.observer_window.scope.v1",
    "fss.agent_report_catalog.observer_window.selection.v1",
    "fss.agent_report_catalog.observer_window.stream.v1",
    "fss.agent_report_catalog.observer_window.request.v1",
    "fss.agent_report_catalog.observer_window.decision.v1",
]

try:
    # Control: unmodified export passes with 0 digest-domain problems.
    baseline = mod.digest_domain_registration_policy(mut_root)
    assert baseline == [], f"clean export had unexpected problems: {baseline}"

    # 2a. Remove each of the 8 observer_window rows individually.
    for domain in domains:
        lines = original.splitlines(keepends=True)
        filtered = [line for line in lines if f"`{domain}`" not in line]
        assert len(filtered) == len(lines) - 1, f"expected 1 row for {domain}"
        reg_path.write_text("".join(filtered), encoding="utf-8")
        problems = mod.digest_domain_registration_policy(mut_root)
        assert problems and any(domain in p for p in problems), (
            f"removing {domain} was not flagged: {problems}"
        )
        print(f"negative_remove_ok: {domain} problems={len(problems)}")

    # 2b. Duplicate one observer_window row.
    lines = original.splitlines(keepends=True)
    dup_line = next(line for line in lines if f"`{domains[0]}`" in line)
    reg_path.write_text(original + dup_line, encoding="utf-8")
    problems = mod.digest_domain_registration_policy(mut_root)
    assert problems and any(domains[0] in p for p in problems), (
        f"duplicate observer_window row was not flagged: {problems}"
    )
    print(f"negative_duplicate_ok: problems={len(problems)}")

    # 2c. Constant-count domain rename (total row count stays identical!).
    renamed = original.replace(
        f"`{domains[3]}`",
        "`fss.agent_report_catalog.observer_window.scope_tampered.v1`",
        1,
    )
    assert renamed != original
    reg_path.write_text(renamed, encoding="utf-8")
    problems = mod.digest_domain_registration_policy(mut_root)
    assert problems and any(domains[3] in p for p in problems), (
        f"constant-count rename was not flagged: {problems}"
    )
    print(f"negative_constant_count_rename_ok: problems={len(problems)}")

    # 2d. Wrong owner crate on an observer_window row (both in-process AND full CLI subprocess!).
    wrong_owner = original.replace(
        "`fss-reference::agent_report_catalog::window::query`",
        "`fss-bogus-owner::window::query`",
        1,
    )
    assert wrong_owner != original
    reg_path.write_text(wrong_owner, encoding="utf-8")
    problems = mod.digest_domain_registration_policy(mut_root)
    assert problems and any("owned by" in p for p in problems), (
        f"wrong owner crate was not flagged: {problems}"
    )
    res = subprocess.run(
        [sys.executable, "-B", "scripts/check-policy.py", "--skip-manifest"],
        cwd=mut_root,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0, "wrong owner crate unexpectedly passed check-policy.py subprocess"
    print(f"negative_wrong_owner_ok: problems={len(problems)} subprocess_rc={res.returncode}")
finally:
    reg_path.write_text(original, encoding="utf-8")
PY

# Case 3: Locked offline reference catalog contracts (28 tests across agent_report + observer_event)
# via check_cargo_tests.py (one target per call so remote/async runners preserve unambiguous harness headers).
run_ref_catalog_tests() {
  (
    set -euo pipefail
    cd "$1"
    python3 -B scripts/check_cargo_tests.py \
      cargo "+$2" test --locked --offline -j "$CARGO_BUILD_JOBS" \
      -p fss-reference --test agent_report_catalog_contract
    python3 -B scripts/check_cargo_tests.py \
      cargo "+$2" test --locked --offline -j "$CARGO_BUILD_JOBS" \
      -p fss-reference --test observer_event_catalog_contract
  )
}
run_case "rust_reference_observer_and_report_catalog" "git_archive:${RESOLVED_COMMIT}:fss-reference" "pass" \
  run_ref_catalog_tests "$EXPORT_DIR" "$TOOLCHAIN"

# Case 4: Locked offline CLI + stdio MCP contract run #1 (10 tests).
run_cli_catalog_tests() {
  (
    set -euo pipefail
    cd "$1"
    python3 -B scripts/check_cargo_tests.py \
      cargo "+$2" test --locked --offline -j "$CARGO_BUILD_JOBS" \
      -p fss-cli --test report_catalog_query_cli_contract
  )
}
run_case "rust_cli_mcp_report_catalog_run1" "git_archive:${RESOLVED_COMMIT}:fss-cli" "pass" \
  run_cli_catalog_tests "$EXPORT_DIR" "$TOOLCHAIN"

# Case 5: Deterministic rerun #2 of CLI + stdio MCP contract (10 tests).
run_case "rust_cli_mcp_report_catalog_run2_deterministic" "git_archive:${RESOLVED_COMMIT}:fss-cli" "pass" \
  run_cli_catalog_tests "$EXPORT_DIR" "$TOOLCHAIN"

# Independent verifier negative self-test on a tampered copy, followed by real bundle verification.
TAMPER_DIR="$WORK_TMP/tampered_bundle"
cp -r "$OUT_DIR" "$TAMPER_DIR"
python3 -B - "$TAMPER_DIR/rc_t44_attempts.jsonl" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text(encoding="utf-8").splitlines()
p.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
PY
if "$0" --verify "$TAMPER_DIR" >/dev/null 2>&1; then
  printf '[FAIL] RC-T44 verifier accepted truncated JSONL bundle\n' >&2
  exit 1
fi
"$0" --verify "$OUT_DIR"
printf '[PASS] RC-T44 complete — redacted proof bundle retained at %s\n' "$OUT_DIR" >&2
