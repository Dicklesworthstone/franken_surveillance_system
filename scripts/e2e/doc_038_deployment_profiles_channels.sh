#!/usr/bin/env bash
# DOC-038 — Deployment Profiles & Release Channels Without Semantic Forks E2E Script.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="working-tree"
if [[ "${1:-}" == "--working-tree" ]]; then
  MODE="working-tree"
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/doc-038/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[doc-038] Stage 1/3: Unit, differential cross-profile parity, and channel fault tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_doc_038_deployment_profiles_channels.py" -v

echo "[doc-038] Stage 2/3: Run live registry-bound cross-profile differential & channel promotion suite"
python3 "$ROOT/scripts/deployment_profiles_channels.py" --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[doc-038] Stage 3/3: Validate 14-field JSONL records and emit summary receipt"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-038/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" "$MODE" <<'PY'
import hashlib, json, pathlib, sys

out_dir = pathlib.Path(sys.argv[1])
summary_path = pathlib.Path(sys.argv[2])
stamp = sys.argv[3]
mode = sys.argv[4]

jsonl_path = out_dir / "doc_038_events.jsonl"
report_path = out_dir / "deployment_profiles_channels_report.json"

required_fields = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
records = []
for idx, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
    rec = json.loads(line)
    missing = sorted(required_fields - set(rec.keys()))
    if missing:
        raise SystemExit(f"record {idx} missing fields: {missing}")
    if rec["failure_identity"] != "none":
        raise SystemExit(f"record {idx} reported failure: {rec['failure_identity']}")
    records.append(rec)

report = json.loads(report_path.read_text(encoding="utf-8"))
if not report.get("differentialParityProven"):
    raise SystemExit("differentialParityProven must be true")

summary = {
    "requirementId": "DOC-038",
    "beadId": "fss-x4a.5.38",
    "status": "passed",
    "timestampUtc": stamp,
    "mode": mode,
    "profiles": report["profiles"],
    "releaseChannels": report["releaseChannels"],
    "sharedDecisionFingerprint": report["sharedDecisionFingerprint"],
    "sharedWorldEnvelopeDigest": report["sharedWorldEnvelopeDigest"],
    "jsonlRecordCount": len(records),
    "reportDigest": report["reportDigest"],
    "reportPath": str(report_path),
    "jsonlPath": str(jsonl_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/doc_038_deployment_profiles_channels.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-038] PASS: {len(records)} 14-field JSONL records verified; reportDigest={report['reportDigest']}; summary -> {summary_path}")
PY
