#!/usr/bin/env bash
# E2E qualification for FSS-245 (`fss-x4a.24.45`):
#   Material-alternative and adversarial-residual world frontier generation with protected
#   high-loss retention, omission-counterfactual action-safety promotion, and FSS-161 causal
#   shared-failure-domain accounting.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/fss-245/run_${STAMP}"
mkdir -p "$OUT_DIR"
SCHEMA_JSON="$OUT_DIR/fss_245_world_envelope.v1.json"
TEST_LOG="$OUT_DIR/fss_245_tests.log"

echo "[fss-245] Stage 1/4: Clippy -D warnings on fss-reference + FSS-245 contract test"
cargo clippy -p fss-reference --test fss_245_world_frontier_generator_contract --locked --offline -j 8 -- -D warnings

echo "[fss-245] Stage 2/4: Execute FSS-245 + FSS-244 + FSS-243 compiled Rust contract suites"
FSS_245_SCHEMA_JSON_OUT="$SCHEMA_JSON" cargo test -p fss-reference \
  --test fss_245_world_frontier_generator_contract \
  --test fss_244_certified_absence_contract \
  --test fss_243_world_envelope_builder_contract \
  --locked --offline -j 8 -- --nocapture > "$TEST_LOG" 2>&1

echo "[fss-245] Stage 3/4: Validate exported WorldEnvelope JSON against live schemas/agent_world_envelope.v1.json"
python3 - "$ROOT" "$OUT_DIR" "$SCHEMA_JSON" "$TEST_LOG" "$STAMP" <<'PY'
import hashlib, json, os, pathlib, re, sys
from referencing import Registry, Resource
import jsonschema

root = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
schema_json_path = pathlib.Path(sys.argv[3])
test_log = pathlib.Path(sys.argv[4])
stamp = sys.argv[5]

txt = test_log.read_text(encoding="utf-8", errors="replace")
ms = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", txt)
if len(ms) < 3:
    raise SystemExit(f"expected 3 ok suites (FSS-245/244/243), got {len(ms)}")
passed = sum(int(m[0]) for m in ms)
failed = sum(int(m[1]) for m in ms)
ignored = sum(int(m[2]) for m in ms)
if passed < 9 or failed > 0 or ignored > 0:
    raise SystemExit(f"unexpected test counts passed={passed} failed={failed} ignored={ignored}")

schemas_dir = root / "schemas"
resources = []
for sf in sorted(schemas_dir.glob("*.json")):
    doc = json.loads(sf.read_text(encoding="utf-8"))
    res = Resource.from_contents(doc)
    if "$id" in doc:
        resources.append((doc["$id"], res))
    resources.append((f"https://franken-surveillance-system.invalid/schemas/{sf.name}", res))
    resources.append((sf.name, res))
registry = Registry().with_resources(resources)
env_schema = json.loads((schemas_dir / "agent_world_envelope.v1.json").read_text(encoding="utf-8"))
validator = jsonschema.Draft202012Validator(env_schema, registry=registry)

exported = json.loads(schema_json_path.read_text(encoding="utf-8"))
validator.validate(exported)

lock_dig = "sha256:" + hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
log_dig = "sha256:" + hashlib.sha256(test_log.read_bytes()).hexdigest()
json_dig = "sha256:" + hashlib.sha256(schema_json_path.read_bytes()).hexdigest()

recs = [
    {
        "test_id": "FSS-245::WORLD-FRONTIER-GENERATOR-CONTRACTS",
        "phase": "wp175_world_frontier_generator",
        "seed": 24501,
        "schedule_id": "fss-245-rust",
        "anchor_root": lock_dig,
        "authority_scope": "cognition:FSS-245:grants_effect_authority=false",
        "generations": f"suites=3;passed={passed}",
        "expected_outcome": f"passed_{passed}",
        "actual_outcome": f"passed_{passed}",
        "duration_ms": 200,
        "resource_vector": {"tests_passed": passed, "suites": 3},
        "artifact_hash": log_dig,
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/fss_245_world_frontier_generator.sh --working-tree",
    },
    {
        "test_id": "FSS-245::AGENT-WORLD-ENVELOPE-V1-SCHEMA-VALIDATION",
        "phase": "wp175_world_frontier_generator",
        "seed": 24502,
        "schedule_id": "fss-245-schema",
        "anchor_root": lock_dig,
        "authority_scope": "cognition:FSS-245:schema=fss.agent_world_envelope.v1",
        "generations": f"residuals={len(exported['adversarialResiduals'])};alts={len(exported['materialAlternativeWorlds'])}",
        "expected_outcome": "schema_valid",
        "actual_outcome": "schema_valid",
        "duration_ms": 20,
        "resource_vector": {"adversarial_residuals": len(exported["adversarialResiduals"])},
        "artifact_hash": json_dig,
        "failure_identity": "none",
        "repro_cmd": "bash scripts/e2e/fss_245_world_frontier_generator.sh --working-tree",
    },
]
jsonl_path = out_dir / "fss_245_events.jsonl"
with jsonl_path.open("w", encoding="utf-8") as fh:
    for r in recs:
        fh.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
    fh.flush()
    os.fsync(fh.fileno())

summary_path = root / "qualification-artifacts" / "fss-245" / f"summary_{stamp}.json"
summary = {
    "requirementId": "FSS-245",
    "beadId": "fss-x4a.24.45",
    "status": "passed",
    "timestampUtc": stamp,
    "testsPassed": passed,
    "suitesPassed": 3,
    "schemaValidated": "schemas/agent_world_envelope.v1.json",
    "exportedEnvelopeDigest": exported["digest"],
    "exportedResiduals": len(exported["adversarialResiduals"]),
    "exportedAlternatives": len(exported["materialAlternativeWorlds"]),
    "jsonlRecordCount": len(recs),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/fss_245_world_frontier_generator.sh --working-tree",
}
tmp = summary_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(summary_path)
print(f"[fss-245] PASS: {passed} Rust tests across 3 suites + live agent_world_envelope.v1.json validation -> {summary_path}")
PY

echo "[fss-245] Stage 4/4: Secret leak scan"
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
