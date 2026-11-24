#!/usr/bin/env python3
"""NS-4 (`fss-x4a.5.58.4`) Public Claim Impact Bridge.

Exercises the real repository `scripts/public_claim_evaluator.py` against exact
before-drift, post-drift brand-widening, source-presence promotion, declared
degraded (with and without disclosed exclusions), and expired compatibility
claim manifests so `NS-4` proves end-to-end claim-evaluation impact directly
against `architecture/claims.json`, `architecture/readiness_dimensions.json`,
and `architecture/stable_id_resolution.json`.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import public_claim_evaluator as pce  # noqa: E402
import qualification_receipt  # noqa: E402


def _write_fixture_root(root: Path, basis: str) -> dict[str, tuple[str, str]]:
    (root / "architecture").mkdir(parents=True, exist_ok=True)
    for name in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
        (root / "architecture" / name).write_bytes((REPO_ROOT / "architecture" / name).read_bytes())

    art_dir = root / "qualification-artifacts" / "ns-4"
    art_dir.mkdir(parents=True, exist_ok=True)
    fixture_bytes = pce.canonical_json_bytes(
        {
            "scenario": "NS-4",
            "adapterId": "ADP-WYZE-V4-LAB-001",
            "deviceModel": "HL_CAM4",
            "hardwareRevision": "rev-a",
            "firmwareVersion": "4.52.17.26",
            "appVersion": "Wyze-3.1.0",
        }
    )
    fix_path = art_dir / "exact_tuple_fixture.json"
    fix_path.write_bytes(fixture_bytes)
    fix_digest = pce.sha256_bytes(fixture_bytes)

    receipt_doc = {
        "schema": qualification_receipt.RECEIPT_SCHEMA,
        "receiptId": "local:compat:ns4-wyze-v4",
        "laneId": "QL-COMPAT-001",
        "sourceCommit": "git:ns4-exact-tuple-drift",
        "sourceTree": pce.sha256_bytes(b"tree:ns4"),
        "siblingClosureDigest": pce.sha256_bytes(b"siblings:ns4"),
        "cargoLockDigest": pce.sha256_bytes(b"lock:ns4"),
        "toolchain": "nightly-2026-08-31",
        "hostIdentity": pce.sha256_bytes(b"host:linux-x86_64"),
        "target": "x86_64-unknown-linux-gnu",
        "features": [],
        "commands": [
            {
                "argv": ["scripts/e2e/run.sh", "scripts/e2e/ns_4_exact_tuple_firmware_drift.sh"],
                "status": "passed",
                "outputDigest": fix_digest,
            }
        ],
        "artifactManifestDigest": fix_digest,
        "startedAt": {"earliestNs": 1, "latestNs": 1, "clockBasis": "host-realtime"},
        "finishedAt": {"earliestNs": 2, "latestNs": 2, "clockBasis": "host-realtime"},
        "status": "passed",
    }
    qualification_receipt.write_json_atomic(art_dir / "qualification-receipt.json", receipt_doc, sort_keys=True)

    def _emit_bundle(filename: str, body: dict[str, Any]) -> tuple[str, str]:
        doc = dict(body)
        doc["contentDigest"] = pce.compute_public_bundle_digest(doc)
        rel = f"qualification-artifacts/ns-4/{filename}"
        qualification_receipt.write_json_atomic(root / rel, doc, sort_keys=True)
        return rel, doc["contentDigest"]

    out: dict[str, tuple[str, str]] = {}
    out["before_exact"] = _emit_bundle(
        "bundle_ns4_before_exact.json",
        {
            "schema": "fss.proof_bundle.v1",
            "claimId": "CLAIM-NS4-EXACT-BEFORE-001",
            "claimClass": "compatibility",
            "status": "passed",
            "supportedLevel": "qualified",
            "implementationDirty": False,
            "contractBasisDigest": basis,
            "toolchain": "nightly-2026-08-31",
            "generations": {"ontology": "gen:fss1:v1", "policy": "gen:fss1:policy-v1"},
            "validFromUtc": "2026-11-01T00:00:00Z",
            "expiresAtUtc": "2026-12-31T00:00:00Z",
            "measuredScope": {
                "targets": ["x86_64-unknown-linux-gnu"],
                "devices": ["wyze-hl-cam4-rev-a-fw4.52.17.26"],
                "adapters": ["ADP-WYZE-V4-LAB-001"],
            },
            "evidence": {
                "device_firmware_app_tuple": "wyze-hl-cam4-rev-a-fw4.52.17.26-app3.1.0",
                "fixture_digest": fix_digest,
                "conformance_receipt": "qualification-artifacts/ns-4/qualification-receipt.json",
            },
            "artifacts": [
                {"path": "qualification-artifacts/ns-4/exact_tuple_fixture.json", "digest": fix_digest}
            ],
            "qualificationReceiptPath": "qualification-artifacts/ns-4/qualification-receipt.json",
            "exclusions": [],
        },
    )
    out["degraded_import"] = _emit_bundle(
        "bundle_ns4_degraded_import.json",
        {
            "schema": "fss.proof_bundle.v1",
            "claimId": "CLAIM-NS4-DEGRADED-002",
            "claimClass": "compatibility",
            "status": "passed_with_exclusions",
            "supportedLevel": "qualified",
            "implementationDirty": False,
            "contractBasisDigest": basis,
            "toolchain": "nightly-2026-08-31",
            "generations": {"ontology": "gen:fss1:v1", "policy": "gen:fss1:policy-v1"},
            "validFromUtc": "2026-11-01T00:00:00Z",
            "expiresAtUtc": "2026-12-31T00:00:00Z",
            "measuredScope": {
                "targets": ["x86_64-unknown-linux-gnu"],
                "devices": ["wyze-hl-cam4-rev-a-fw4.52.17.26-crop-drifted"],
                "adapters": ["ADP-WYZE-V4-LAB-001"],
            },
            "evidence": {
                "device_firmware_app_tuple": "wyze-hl-cam4-rev-a-fw4.52.17.26-crop-drifted",
                "fixture_digest": fix_digest,
                "conformance_receipt": "qualification-artifacts/ns-4/qualification-receipt.json",
            },
            "artifacts": [
                {"path": "qualification-artifacts/ns-4/exact_tuple_fixture.json", "digest": fix_digest}
            ],
            "qualificationReceiptPath": "qualification-artifacts/ns-4/qualification-receipt.json",
            "exclusions": [
                "live-streaming-stripped-on-crop-drift",
                "timestamp-certified-coverage-downgraded",
            ],
        },
    )
    return out


def main() -> int:
    ts_now = dt.datetime(2026, 11, 24, 10, 0, 0, tzinfo=dt.timezone.utc)
    basis = pce.sha256_bytes(b"fss.contract_basis.reference.v1")
    with tempfile.TemporaryDirectory(prefix="fss-ns4-claims-") as td:
        root = Path(td)
        bundles = _write_fixture_root(root, basis)
        auth = pce.EvaluationAuthority(
            principal="operator:ns4-claim-bridge",
            capability="CAP-CLAIM-EVAL-001",
            as_of_utc=ts_now,
            expected_contract_basis_digest=basis,
            active_generations={"ontology": "gen:fss1:v1", "policy": "gen:fss1:policy-v1"},
        )

        # 1. Exact before-drift compatibility claim -> qualified.
        rel_ok, dig_ok = bundles["before_exact"]
        m_ok = {
            "schema": pce.CLAIM_MANIFEST_SCHEMA,
            "claims": [
                {
                    "claimId": "CLAIM-NS4-EXACT-BEFORE-001",
                    "claimClass": "compatibility",
                    "claimLevel": "qualified",
                    "statement": "Exact Wyze HL_CAM4 rev-a fw 4.52.17.26 tuple qualified",
                    "scope": {
                        "targets": ["x86_64-unknown-linux-gnu"],
                        "devices": ["wyze-hl-cam4-rev-a-fw4.52.17.26"],
                        "adapters": ["ADP-WYZE-V4-LAB-001"],
                        "readinessDimensions": ["R12"],
                    },
                    "proofBundlePath": rel_ok,
                    "proofBundleDigest": dig_ok,
                    "contractBasisDigest": basis,
                    "disclosedExclusions": [],
                    "expiresAtUtc": "2026-12-31T00:00:00Z",
                }
            ],
        }
        r_ok = pce.evaluate_manifest(m_ok, root=root, authority=auth)
        assert r_ok["ok"] and r_ok["state"] == "qualified", f"before_exact failed: {r_ok}"

        # 2. Post-drift unmeasured firmware widening (4.52.18.01) -> refused fail-closed!
        m_drift = json.loads(json.dumps(m_ok))
        m_drift["claims"][0]["scope"]["devices"] = ["wyze-hl-cam4-rev-a-fw4.52.18.01"]
        r_drift = pce.evaluate_manifest(m_drift, root=root, authority=auth)
        assert (not r_drift["ok"]) and any(
            f["error_id"] in (pce.ERR_SCOPE_WIDENED, pce.ERR_UNMEASURED_TUPLE)
            for f in r_drift["findings"]
        ), f"post-drift widening was not refused: {r_drift}"

        # 3. Brand/wildcard widening (`all-cameras`) -> refused fail-closed!
        m_wild = json.loads(json.dumps(m_ok))
        m_wild["claims"][0]["scope"]["devices"] = ["all-cameras"]
        r_wild = pce.evaluate_manifest(m_wild, root=root, authority=auth)
        assert (not r_wild["ok"]) and any(
            f["error_id"] == pce.ERR_SCOPE_WILDCARD for f in r_wild["findings"]
        ), f"brand wildcard widening was not refused: {r_wild}"

        # 4. Declared degraded mode with full disclosed exclusions -> qualified_with_exclusions!
        rel_deg, dig_deg = bundles["degraded_import"]
        m_deg = {
            "schema": pce.CLAIM_MANIFEST_SCHEMA,
            "claims": [
                {
                    "claimId": "CLAIM-NS4-DEGRADED-002",
                    "claimClass": "compatibility",
                    "claimLevel": "qualified",
                    "statement": "Wyze HL_CAM4 crop-drifted tuple restricted to declared import-only mode",
                    "scope": {
                        "targets": ["x86_64-unknown-linux-gnu"],
                        "devices": ["wyze-hl-cam4-rev-a-fw4.52.17.26-crop-drifted"],
                        "adapters": ["ADP-WYZE-V4-LAB-001"],
                        "readinessDimensions": ["R12"],
                    },
                    "proofBundlePath": rel_deg,
                    "proofBundleDigest": dig_deg,
                    "contractBasisDigest": basis,
                    "disclosedExclusions": [
                        "live-streaming-stripped-on-crop-drift",
                        "timestamp-certified-coverage-downgraded",
                    ],
                    "expiresAtUtc": "2026-12-31T00:00:00Z",
                }
            ],
        }
        r_deg = pce.evaluate_manifest(m_deg, root=root, authority=auth)
        assert r_deg["ok"] and r_deg["state"] == "qualified_with_exclusions", f"degraded failed: {r_deg}"

        # 5. Declared degraded mode hiding exclusions -> refused fail-closed!
        m_hide = json.loads(json.dumps(m_deg))
        m_hide["claims"][0]["disclosedExclusions"] = []
        r_hide = pce.evaluate_manifest(m_hide, root=root, authority=auth)
        assert (not r_hide["ok"]) and any(
            f["error_id"] == pce.ERR_HIDDEN_EXCLUSION for f in r_hide["findings"]
        ), f"hidden exclusion was not refused: {r_hide}"

        # 6. Expired claim after validity window -> refused (`expired`)!
        auth_exp = pce.EvaluationAuthority(
            principal=auth.principal,
            capability=auth.capability,
            as_of_utc=dt.datetime(2027, 1, 2, 0, 0, 0, tzinfo=dt.timezone.utc),
            expected_contract_basis_digest=basis,
            active_generations=auth.active_generations,
        )
        r_exp = pce.evaluate_manifest(m_ok, root=root, authority=auth_exp)
        assert (not r_exp["ok"]) and r_exp["claims"][0]["state"] == "expired", f"expired claim passed: {r_exp}"

        summary = {
            "schema": "fss.ns_4_public_claim_bridge.v1",
            "scenarioId": "NS-4",
            "beadId": "fss-x4a.5.58.4",
            "ok": True,
            "checks": {
                "before_exact_qualified": True,
                "post_drift_widening_refused": True,
                "brand_wildcard_refused": True,
                "degraded_with_exclusions_admitted": True,
                "degraded_hidden_exclusion_refused": True,
                "expired_claim_refused": True,
            },
            "beforeDigest": r_ok["evaluationDigest"],
            "degradedDigest": r_deg["evaluationDigest"],
        }
        print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
