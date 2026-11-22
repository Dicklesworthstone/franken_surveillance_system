#!/usr/bin/env bash
# FSS-194 (`fss-x4a.26.14`) E2E verification: prove complete local qualification,
# interrupted target-matrix resume, SBOM/license cross-check, separated signing
# authority, and root-last upload + download-and-verify release publication
# succeed with GitHub-hosted runners and external network unavailable.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_194_offline_release_no_gh.sh"
e2e_init "fss_194_offline_release_no_gh" "fss-x4a.26.14" "$@"

e2e_step "offline_release_unit_and_fault_suite" -- python3 -m unittest -v tests/test_offline_release_no_gh.py
e2e_expect_exit "offline_release_unit_and_fault_suite" 0

e2e_step "wp190_prereq_matrix_sbom_signing_pub" -- python3 -m unittest \
  tests/test_target_matrix.py \
  tests/test_sbom_crosscheck.py \
  tests/test_signing_authority.py \
  tests/test_release_publication.py
e2e_expect_exit "wp190_prereq_matrix_sbom_signing_pub" 0

e2e_step "cli_e2e_no_gh_runners_positive_and_negative" -- python3 -B - "$_E2E_REPO_ROOT" <<'PY'
import json, subprocess, sys, tempfile
from pathlib import Path

repo = Path(sys.argv[1])
script = repo / "scripts" / "offline_release_harness.py"
sys.path.insert(0, str(repo / "scripts"))
import offline_release_harness as orh

with tempfile.TemporaryDirectory(prefix="fss194-e2e-") as td:
    base = Path(td)
    dead_bin = base / "dead-gh"
    orh.install_unavailable_gh_stub(dead_bin)
    env = orh.build_offline_env(dead_gh_bin_dir=dead_bin)

    # 1. Positive offline release rehearsal with 2-target interrupted resume + root-last verify.
    ok_work = base / "ok-run"
    p_ok = subprocess.run(
        [
            sys.executable, str(script), "run",
            "--work-dir", str(ok_work),
            "--release-id", "rel:e2e-no-gh:v0.2.0",
            "--version", "0.2.0",
            "--targets", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
            "--simulate-capacity", "sufficient",
        ],
        env=env, capture_output=True, text=True, check=True, timeout=30,
    )
    ok_json = json.loads(p_ok.stdout)
    assert ok_json["ok"] is True and ok_json["state"] == "published_verified", ok_json

    p_ver = subprocess.run(
        [
            sys.executable, str(script), "verify-receipt",
            "--receipt", str(ok_work / "offline_release_rehearsal_receipt.json"),
        ],
        env=env, capture_output=True, text=True, check=True, timeout=30,
    )
    ver_json = json.loads(p_ver.stdout)
    assert ver_json["ok"] is True and ver_json["receiptDigest"] == ok_json["receiptDigest"], ver_json

    # 2. Negative path: partial target matrix without resume MUST exit 1 with blocked_partial_matrix.
    neg_work = base / "neg-partial"
    p_neg = subprocess.run(
        [
            sys.executable, str(script), "run",
            "--work-dir", str(neg_work),
            "--release-id", "rel:e2e-no-gh:partial",
            "--version", "0.2.1",
            "--targets", "x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
            "--simulate-capacity", "sufficient",
            "--no-matrix-resume",
        ],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert p_neg.returncode == 1, p_neg.stdout
    neg_json = json.loads(p_neg.stdout)
    assert neg_json["state"] == "blocked_partial_matrix", neg_json

    print(json.dumps({
        "rehearsal_state": ok_json["state"],
        "receipt_digest": ok_json["receiptDigest"],
        "gh_probe_exit": ok_json["details"]["ghUnavailableProbe"]["exitCode"],
        "negative_partial_state": neg_json["state"],
    }, sort_keys=True))
PY
e2e_expect_exit "cli_e2e_no_gh_runners_positive_and_negative" 0

e2e_summary
