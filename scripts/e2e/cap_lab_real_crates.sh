#!/usr/bin/env bash
# CAP- LAB scenarios on real crates (fss-2h5zq.12):
# 1. Resolve fss-lab via e2e_bin.
# 2. Run each of the six scenarios into its own fresh tmp root and verify disposition,
#    knowledge labels, digests and exit code against the expected contract table.
# 3. Rerun each scenario into a second fresh root and assert byte-identical stdout sha256.
# 4. Run `fss-lab matrix` twice, assert byte-identical stdout sha256, and record
#    `lab_matrix_baseline_sha256` for downstream parity checks (fss-2h5zq.14/.52/.56).
# 5. Log the on-disk layout (sorted relative paths and byte sizes only, never contents)
#    of one scenario root as custody evidence.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_real_crates.sh"
e2e_init "lab_real_crates" "fss-2h5zq.12" "$@"

SCENARIOS=(
    "quiet|certified_quiet|quiet|true|false|certified|not_applicable|0"
    "raccoon|benign_activity|benign|false|false|activity_present|not_applicable|0"
    "intrusion|corroborated_threat|corroborated_threat|false|false|threat_present|corroborated|0"
    "sneaky|protected_residual|protected_residual|false|false|coverage_gap|single_source|1"
    "lost-ack|corroborated_threat|corroborated_threat|false|true|threat_present|corroborated|0"
    "corrupt-source|protected_residual|protected_residual|false|false|source_corrupt|not_applicable|1"
)

if [[ "$_E2E_LIST" -eq 1 ]]; then
    for row in "${SCENARIOS[@]}"; do
        IFS='|' read -r name _ <<< "$row"
        printf '%s\n' "scenario_${name}" "scenario_${name}_exit" "scenario_${name}_verify" "scenario_${name}_verify_exit" "determinism_${name}"
    done
    printf '%s\n' "matrix_run_a" "matrix_run_a_exit" "matrix_run_b" "matrix_run_b_exit" "matrix_schema" "lab_matrix_baseline_sha256" "disk_layout_intrusion" "disk_layout_intrusion_exit"
    e2e_summary
fi

LAB_BIN="$(e2e_bin "fss-lab")"
WORK_DIR="$(e2e_tmpdir)"

verify_scenario_json() {
    python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$9" <<'PY'
import json
import sys

(
    json_path,
    scenario,
    exp_envelope,
    exp_disposition,
    exp_absence_cert,
    exp_transient,
    exp_absence_label,
    exp_corrob,
    exp_has_gaps,
) = sys.argv[1:10]

with open(json_path, "r", encoding="utf-8") as fh:
    doc = json.load(fh)

assert doc["schema"] == "fss.lab.scenario.v2", doc.get("schema")
assert doc["scenario"] == scenario, doc.get("scenario")
assert doc["envelope"] == exp_envelope, doc.get("envelope")
assert doc["event_disposition"] == exp_disposition, doc.get("event_disposition")
assert str(doc["absence_certified"]).lower() == exp_absence_cert, doc.get("absence_certified")
assert str(doc["transient_indeterminate"]).lower() == exp_transient, doc.get("transient_indeterminate")
assert isinstance(doc["ledger_sequence"], int) and doc["ledger_sequence"] >= 1, doc.get("ledger_sequence")
assert isinstance(doc["ledger_anchor_root"], str) and doc["ledger_anchor_root"].startswith("sha256:"), doc.get("ledger_anchor_root")
assert isinstance(doc["publication_root"], str) and doc["publication_root"].startswith("sha256:"), doc.get("publication_root")

knowledge = doc["knowledge"]
if exp_absence_label == "certified":
    assert knowledge["absence"] == "certified", knowledge
else:
    assert knowledge["absence"] == {"not_certifiable": exp_absence_label}, knowledge
assert knowledge["corroboration"] == exp_corrob, knowledge
gaps = knowledge["coverage_gaps"]
assert isinstance(gaps, list), knowledge
if exp_has_gaps == "1":
    assert len(gaps) > 0, f"expected non-empty coverage_gaps for {scenario}"
else:
    assert len(gaps) == 0, f"expected empty coverage_gaps for {scenario}, got {gaps}"

print(json.dumps({
    "scenario": scenario,
    "envelope": doc["envelope"],
    "disposition": doc["event_disposition"],
    "ledger_sequence": doc["ledger_sequence"],
    "ledger_anchor_root": doc["ledger_anchor_root"],
    "publication_root": doc["publication_root"],
    "knowledge": knowledge,
}, sort_keys=True))
PY
}

list_root_layout() {
    python3 - "$1" <<'PY'
import os
import sys

root = sys.argv[1]
entries = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames.sort()
    for name in sorted(filenames):
        full = os.path.join(dirpath, name)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        size = os.path.getsize(full)
        entries.append((rel, size))
if not entries:
    sys.exit("expected non-empty deployment root layout")
for rel, size in sorted(entries):
    print(f"{size:8d}  {rel}")
PY
}

for row in "${SCENARIOS[@]}"; do
    IFS='|' read -r name envelope disposition absence_cert transient absence_label corrob has_gaps <<< "$row"
    root_a="${WORK_DIR}/${name}_a"
    root_b="${WORK_DIR}/${name}_b"
    out_a="${WORK_DIR}/${name}_a.json"
    out_b="${WORK_DIR}/${name}_b.json"

    e2e_step "scenario_${name}" -- bash -c '"$1" run "$2" --root "$3" > "$4"' _ "$LAB_BIN" "$name" "$root_a" "$out_a"
    e2e_expect_exit "scenario_${name}_exit" 0

    if [[ -f "$out_a" ]]; then
        e2e_step "scenario_${name}_verify" -- verify_scenario_json "$out_a" "$name" "$envelope" "$disposition" "$absence_cert" "$transient" "$absence_label" "$corrob" "$has_gaps"
        e2e_expect_exit "scenario_${name}_verify_exit" 0

        "$LAB_BIN" run "$name" --root "$root_b" > "$out_b"
        sha_a="$(sha256sum "$out_a" | cut -d' ' -f1)"
        sha_b="$(sha256sum "$out_b" | cut -d' ' -f1)"
        e2e_expect_eq "determinism_${name}" "$sha_a" "$sha_b"
    fi
done

mat_root_a="${WORK_DIR}/matrix_a"
mat_root_b="${WORK_DIR}/matrix_b"
mat_out_a="${WORK_DIR}/matrix_a.json"
mat_out_b="${WORK_DIR}/matrix_b.json"

e2e_step "matrix_run_a" -- bash -c '"$1" matrix --root "$2" > "$3"' _ "$LAB_BIN" "$mat_root_a" "$mat_out_a"
e2e_expect_exit "matrix_run_a_exit" 0
e2e_step "matrix_run_b" -- bash -c '"$1" matrix --root "$2" > "$3"' _ "$LAB_BIN" "$mat_root_b" "$mat_out_b"
e2e_expect_exit "matrix_run_b_exit" 0

if [[ -f "$mat_out_a" && -f "$mat_out_b" ]]; then
    e2e_expect_json_field "matrix_schema" "$mat_out_a" ".schema" '"fss.lab.matrix.v1"'
    mat_sha_a="$(sha256sum "$mat_out_a" | cut -d' ' -f1)"
    mat_sha_b="$(sha256sum "$mat_out_b" | cut -d' ' -f1)"
    e2e_expect_eq "lab_matrix_baseline_sha256" "$mat_sha_a" "$mat_sha_b"
fi

if [[ -d "${WORK_DIR}/intrusion_a" ]]; then
    e2e_step "disk_layout_intrusion" -- list_root_layout "${WORK_DIR}/intrusion_a"
    e2e_expect_exit "disk_layout_intrusion_exit" 0
fi

e2e_summary
