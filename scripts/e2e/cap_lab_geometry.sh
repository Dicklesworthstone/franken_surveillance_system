#!/usr/bin/env bash
# CAP- GEO lab sneaky geometry + matrix stability e2e (fss-2h5zq.56):
# 1. Resolve fss-lab via e2e_bin and run `fss-lab run sneaky` into a fresh root.
# 2. Verify and log the sneaky report's geometric_coverage object (basis/mesh/scene/pose
#    digests, front-walk observed vs side-passage occluded/outside_frustum, witness digest)
#    and its investigate.probe_uncovered_zone affordance.
# 3. Run each of the five non-sneaky scenarios into fresh roots and verify their exact
#    stdout SHA-256 digests match the stored fss-2h5zq.12 baselines and omit geometric_coverage.
# 4. Run `fss-lab matrix` into a fresh root and assert stdout SHA-256 equals
#    lab_matrix_baseline_sha256 from fss-2h5zq.12.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_geometry.sh"
e2e_init "lab_geometry" "fss-2h5zq.56" "$@"

# Stored baselines from fss-2h5zq.12 (cap_lab_real_crates.sh, run_0001.log).
SNEAKY_BASELINE_SHA256="4d690c2f4e1c5e07024264d220e7ad6e83f2257ad22fbe22aa70bec1840c62ba"
LAB_MATRIX_BASELINE_SHA256="3ad84fceedd12f5bbfc88ea16bf4574ad93cce299092f689d0f2bd3afe3beac8"

OTHER_SCENARIOS=(
    "quiet|64fa6a2e2e5dd0e241f530eb67b600fce6427866ac5ebb26386edb4d6c331ba7"
    "raccoon|07e0cb405513ccbf935513e516c34c1a8df5a2be3407d726cb7389939a733743"
    "intrusion|f9bb0359614c061e9db4b559fb4b3cd2b72419be3a91bad896e981924145b4ad"
    "lost-ack|0b33526f74b7b22b2fb96f5a8a757106fb391d49dfeb1401fd2aae04f6f5baa1"
    "corrupt-source|17732f1de0de93f987190681461323ee08ddd26ba9c533650455a42970458eb2"
)

if [[ "$_E2E_LIST" -eq 1 ]]; then
    printf '%s\n' \
        "sneaky_run" "sneaky_run_exit" "sneaky_sha256" \
        "sneaky_geometric_coverage" "sneaky_geometric_coverage_exit" \
        "sneaky_affordance" "sneaky_affordance_exit"
    for row in "${OTHER_SCENARIOS[@]}"; do
        IFS='|' read -r name _ <<< "$row"
        printf '%s\n' "baseline_${name}_run" "baseline_${name}_run_exit" "baseline_${name}_sha256" "baseline_${name}_no_geo" "baseline_${name}_no_geo_exit"
    done
    printf '%s\n' "matrix_run" "matrix_run_exit" "matrix_baseline_sha256"
    e2e_summary
fi

verify_sneaky_geometry() {
    python3 - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)

assert doc["schema"] == "fss.lab.scenario.v2", doc.get("schema")
assert doc["scenario"] == "sneaky", doc.get("scenario")
assert doc["envelope"] == "protected_residual", doc.get("envelope")
assert doc["absence_certified"] is False, doc.get("absence_certified")
assert doc["knowledge"]["absence"] == {"not_certifiable": "coverage_gap"}, doc["knowledge"]
assert doc["knowledge"]["corroboration"] == "single_source", doc["knowledge"]

geo = doc["geometric_coverage"]
assert isinstance(geo, dict), "missing geometric_coverage"
for key in ("basis_digest", "mesh_digest", "source_scene_digest"):
    val = geo.get(key)
    assert isinstance(val, str) and val.startswith("sha256:"), (key, val)
cw = geo.get("coverage_witness")
assert isinstance(cw, dict), "missing coverage_witness"
cw_digest = cw.get("digest")
assert isinstance(cw_digest, str) and cw_digest.startswith("sha256:"), cw
assert cw.get("authorized_domain") == ["zone:front-walk", "zone:side-passage"], cw
assert cw.get("observed_domain") == ["zone:front-walk"], cw
assert len(geo["poses"]) == 2, geo["poses"]

zones = {z["zone"]: z for z in geo["zones"]}
assert set(zones.keys()) == {"zone:front-walk", "zone:side-passage"}, zones.keys()
front = zones["zone:front-walk"]
side = zones["zone:side-passage"]
assert front["state"] == "observed" and front["tick"] == 2, front
assert side["state"] == "not_observable" and side["tick"] == 3, side

side_cams = {c["camera"]: c for c in side["cameras"]}
assert side_cams["cam-front"]["state"] == "outside_frustum", side_cams["cam-front"]
assert side_cams["cam-front"]["outside_frustum"] == 64, side_cams["cam-front"]
assert side_cams["cam-side"]["state"] == "occluded", side_cams["cam-side"]
assert side_cams["cam-side"]["occluded"] == 64, side_cams["cam-side"]

print(json.dumps({
    "basis_digest": geo["basis_digest"],
    "mesh_digest": geo["mesh_digest"],
    "source_scene_digest": geo["source_scene_digest"],
    "witness_digest": cw_digest,
    "front_walk_state": front["state"],
    "side_zone_state": side["state"],
    "side_cam_front": side_cams["cam-front"]["state"],
    "side_cam_side": side_cams["cam-side"]["state"],
}, sort_keys=True))
PY
}

verify_sneaky_affordance() {
    python3 - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)

affordances = doc.get("affordances")
assert isinstance(affordances, list) and len(affordances) >= 1, affordances
probe = affordances[0]
assert probe["class"] == "probe", probe
assert probe["operation"] == "investigate.probe_uncovered_zone", probe
assert probe["zone"] == "zone:side-passage", probe
assert "cam-front outside_frustum" in probe["reason"], probe
assert "cam-side occluded" in probe["reason"], probe
assert not any(a.get("operation") == "effect.prepare_alert" for a in affordances), affordances

print(json.dumps({
    "class": probe["class"],
    "operation": probe["operation"],
    "zone_occluded": True,
    "affordance_count": len(affordances),
}, sort_keys=True))
PY
}

verify_no_geometric_coverage() {
    python3 - "$1" "$2" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)

assert doc["scenario"] == sys.argv[2], doc.get("scenario")
assert "geometric_coverage" not in doc, f"unexpected geometric_coverage in {sys.argv[2]}"
print(f"{sys.argv[2]}: no geometric_coverage")
PY
}

LAB_BIN="$(e2e_bin "fss-lab")"
WORK_DIR="$(e2e_tmpdir)"

sneaky_root="${WORK_DIR}/sneaky"
sneaky_json="${WORK_DIR}/sneaky.json"
e2e_step "sneaky_run" -- bash -c '"$1" run sneaky --root "$2" > "$3"' _ "$LAB_BIN" "$sneaky_root" "$sneaky_json"
e2e_expect_exit "sneaky_run_exit" 0

if [[ -f "$sneaky_json" ]]; then
    sneaky_sha="$(sha256sum "$sneaky_json" | cut -d' ' -f1)"
    e2e_expect_eq "sneaky_sha256" "$SNEAKY_BASELINE_SHA256" "$sneaky_sha"
    e2e_step "sneaky_geometric_coverage" -- verify_sneaky_geometry "$sneaky_json"
    e2e_expect_exit "sneaky_geometric_coverage_exit" 0
    e2e_step "sneaky_affordance" -- verify_sneaky_affordance "$sneaky_json"
    e2e_expect_exit "sneaky_affordance_exit" 0
fi

for row in "${OTHER_SCENARIOS[@]}"; do
    IFS='|' read -r name expected_sha <<< "$row"
    sroot="${WORK_DIR}/${name}"
    sjson="${WORK_DIR}/${name}.json"
    e2e_step "baseline_${name}_run" -- bash -c '"$1" run "$2" --root "$3" > "$4"' _ "$LAB_BIN" "$name" "$sroot" "$sjson"
    e2e_expect_exit "baseline_${name}_run_exit" 0
    if [[ -f "$sjson" ]]; then
        actual_sha="$(sha256sum "$sjson" | cut -d' ' -f1)"
        e2e_expect_eq "baseline_${name}_sha256" "$expected_sha" "$actual_sha"
        e2e_step "baseline_${name}_no_geo" -- verify_no_geometric_coverage "$sjson" "$name"
        e2e_expect_exit "baseline_${name}_no_geo_exit" 0
    fi
done

mat_root="${WORK_DIR}/matrix"
mat_json="${WORK_DIR}/matrix.json"
e2e_step "matrix_run" -- bash -c '"$1" matrix --root "$2" > "$3"' _ "$LAB_BIN" "$mat_root" "$mat_json"
e2e_expect_exit "matrix_run_exit" 0
if [[ -f "$mat_json" ]]; then
    mat_sha="$(sha256sum "$mat_json" | cut -d' ' -f1)"
    e2e_expect_eq "matrix_baseline_sha256" "$LAB_MATRIX_BASELINE_SHA256" "$mat_sha"
fi

e2e_summary
