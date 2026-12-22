#!/usr/bin/env bash
# E2E qualification for FSS-244 (`fss-x4a.24.44`):
#   Certified-absence objects with domain, continuity, authorization, coverage, model-floor,
#   exclusions, validity, and invalidation witnesses + WorldEnvelopeBuilder integration +
#   FSSABS01 v1 durable codec + agent_world_envelope.v1.json projection validation.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
ART_DIR="$ROOT/qualification-artifacts/fss-244"
RUN_DIR="$ART_DIR/run_${RUN_ID}"
mkdir -p "$RUN_DIR"

JSONL_OUT="$RUN_DIR/fss_244_events.jsonl"
PROJ_OUT="$RUN_DIR/certified_absence_projections.jsonl"
: > "$JSONL_OUT"
: > "$PROJ_OUT"

echo "[fss-244] Stage 1/3: Clippy -D warnings on FSS-244 certified-absence & FSS-243 regression targets"
cargo clippy -p fss-reference \
  --test fss_244_certified_absence_contract \
  --test fss_243_world_envelope_builder_contract \
  --locked --offline -j 8 -- -D warnings

echo "[fss-244] Stage 2/3: Run FSS-244 certified-absence & FSS-243 WorldEnvelopeBuilder regression suites"
FSS_244_JSONL_OUT="$JSONL_OUT" FSS_244_PROJECTIONS_OUT="$PROJ_OUT" \
  cargo test -p fss-reference \
    --test fss_244_certified_absence_contract \
    --test fss_243_world_envelope_builder_contract \
    --locked --offline -j 8 -- --nocapture

echo "[fss-244] Stage 3/3: Validate 14-field JSONL records, agent_world_envelope.v1.json projection schema & emit summary"
python3 - "$ROOT" "$JSONL_OUT" "$PROJ_OUT" "$ART_DIR/summary_${RUN_ID}.json" "$RUN_ID" <<'PY'
import hashlib, json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
jsonl_path = pathlib.Path(sys.argv[2])
proj_path = pathlib.Path(sys.argv[3])
summary_path = pathlib.Path(sys.argv[4])
run_id = sys.argv[5]

required_fields = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root", "authority_scope",
    "generations", "expected_outcome", "actual_outcome", "duration_ms",
    "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
if len(recs) < 4:
    raise SystemExit(f"expected >= 4 14-field JSONL records, got {len(recs)}")
for idx, rec in enumerate(recs):
    missing = required_fields - set(rec.keys())
    if missing:
        raise SystemExit(f"JSONL line {idx + 1} missing required fields: {sorted(missing)}")

# Validate every emitted certifiedAbsences JSON projection directly against schemas/agent_world_envelope.v1.json!
schema = json.loads((root / "schemas" / "agent_world_envelope.v1.json").read_text(encoding="utf-8"))
item_schema = schema["properties"]["certifiedAbsences"]["items"]
req_proj = set(item_schema["required"])
allowed_proj = set(item_schema["properties"].keys())
allowed_comp = set(item_schema["properties"]["completeness"]["enum"])
id_pat = re.compile(item_schema["properties"]["absenceId"]["pattern"])

projs = [json.loads(line) for line in proj_path.read_text(encoding="utf-8").splitlines() if line.strip()]
if len(projs) < 3:
    raise SystemExit(f"expected >= 3 certifiedAbsences JSON projections, got {len(projs)}")
seen_completeness = set()
for idx, p in enumerate(projs):
    if set(p.keys()) != allowed_proj or not req_proj.issubset(p.keys()):
        raise SystemExit(f"projection {idx + 1} keys mismatch schema: {sorted(p.keys())}")
    if not id_pat.match(p["absenceId"]):
        raise SystemExit(f"projection {idx + 1} invalid absenceId: {p['absenceId']}")
    if p["completeness"] not in allowed_comp:
        raise SystemExit(f"projection {idx + 1} invalid completeness: {p['completeness']}")
    iv = p["interval"]
    if set(iv.keys()) != {"startNs", "endNs"} or iv["startNs"] >= iv["endNs"]:
        raise SystemExit(f"projection {idx + 1} invalid interval: {iv}")
    for wid in p["coverageWitnessIds"]:
        if not id_pat.match(wid):
            raise SystemExit(f"projection {idx + 1} invalid coverageWitnessId: {wid}")
    seen_completeness.add(p["completeness"])

if seen_completeness != {"certified_complete", "bounded_complete", "uncertified"}:
    raise SystemExit(f"expected all 3 completeness states projected, got {sorted(seen_completeness)}")

summary = {
    "requirementId": "FSS-244",
    "beadId": "fss-x4a.24.44",
    "runId": run_id,
    "status": "passed",
    "jsonlRecordCount": len(recs),
    "jsonlDigest": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "projectionsValidated": len(projs),
    "completenessStatesVerified": sorted(seen_completeness),
    "schemaPath": "schemas/agent_world_envelope.v1.json#/properties/certifiedAbsences/items",
    "reproCmd": "bash scripts/e2e/fss_244_certified_absence.sh --working-tree",
}
tmp = summary_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(summary_path)
print(f"[fss-244] PASS: {len(recs)} JSONL records + {len(projs)} schema-valid projections verified; summary -> {summary_path}")
PY
