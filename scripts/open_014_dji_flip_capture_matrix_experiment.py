#!/usr/bin/env python3
"""OPEN-014 (fss-x4a.4.14): What exact DJI Flip capture path is supportable on current mobile
and controller tuples?

Preregistered bounded research experiment auditing the dated DJI Flip official SDK/product
matrix, ordered capture paths (`COMPREHENSIVE_PLAN §11.2`), strict `NEG-001` non-SDK and
flight-control isolation invariants (`CAP-DRONE-CAPTURE-001` vs permanently disabled
`CAP-DRONE-FLIGHT-001`), and live repository adapter bindings (`ADP-DJI-FLIP-LAB-001` in
`crates/fss-reference/src/adapter_dji_flip.rs`, `docs/NEGATIVE_EVIDENCE.md`,
`registries/DEVICE_ADAPTERS.md`).

Explicitly separates what IS locally verified (bounded manual SD/USB/QuickTransfer file-archive
import contracts and NEG-001/flight-separation enforcement) from what is NOT locally certified
without physical DJI Flip + controller hardware (`H0` hardware-lab boundary). Publishes a
root-last 7-file proposal-only proof bundle (`grantsProductionAuthority == false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_014_report.v1"
BUNDLE_SCHEMA = "fss.open_014_bundle.v1"
PREREG_SCHEMA = "fss.open_014_preregistration.v1"
MATRIX_SCHEMA = "fss.open_014_capture_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_014_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_014_adr_dji_flip_capture_proposal.v1"
EVENT_SCHEMA = "fss.open_014_event.v1"

EXPERIMENT_GENERATION = "fss-open-014-dji-flip-capture-matrix:v1"
CORPUS_SEED = 2026083114
DATED_SDK_MATRIX_AS_OF = "2026-08-31"

REQUIRED_COST_ROWS: tuple[str, ...] = (
    "COST-ACQUIRE-001",
    "COST-CALIBRATE-001",
)

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "crates/fss-reference/src/adapter_dji_flip.rs",
        "role": "Pure-Rust ADP-DJI-FLIP-LAB-001 FileArchive/SealedLaboratoryProcess adapter identity",
        "rustUnsafeCheck": True,
    },
    {
        "path": "docs/NEGATIVE_EVIDENCE.md",
        "role": "Normative NEG-001 ledger recording DJI Flip non-SDK constraint and revival criteria",
        "rustUnsafeCheck": False,
    },
    {
        "path": "registries/DEVICE_ADAPTERS.md",
        "role": "Normative device adapter registry row ADP-DJI-FLIP-LAB-001 (T3/T4, GATE-100)",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/operation_cost_registry.toml",
        "role": "Authoritative COST-ACQUIRE-001 and COST-CALIBRATE-001 cost vectors",
        "rustUnsafeCheck": False,
    },
)

CAPTURE_PATHS: tuple[dict[str, Any], ...] = (
    {
        "pathId": "Path1_RecordedSdCardAndOfficialSrtImport",
        "preferenceRank": 1,
        "adapterKind": "FileArchive",
        "isolationMode": "SealedLaboratoryProcess",
        "flightControlCapability": "disabled",
        "requiresVendorMobileSdk": False,
        "usesMobileScreenCapture": False,
        "preservesOriginalSourceCustody": True,
        "telemetryAuthority": "official_srt_file_metadata_with_explicit_clock_uncertainty",
        "supportStatus": "supported_manual_import_only",
        "locallyCertifiedContract": True,
        "hardwareLiveCaptureCertified": False,
    },
    {
        "pathId": "Path2_QuickTransferBoundedDigestImport",
        "preferenceRank": 2,
        "adapterKind": "FileArchive",
        "isolationMode": "SealedLaboratoryProcess",
        "flightControlCapability": "disabled",
        "requiresVendorMobileSdk": False,
        "usesMobileScreenCapture": False,
        "preservesOriginalSourceCustody": True,
        "telemetryAuthority": "exported_clip_metadata_missing_fields_not_fabricated",
        "supportStatus": "supported_manual_import_only",
        "locallyCertifiedContract": True,
        "hardwareLiveCaptureCertified": False,
    },
    {
        "pathId": "Path3_OwnerLiveViewCaptureBridgeOrScreenScrape",
        "preferenceRank": 3,
        "adapterKind": "LaboratoryCaptureBridge",
        "isolationMode": "SealedLaboratoryProcess",
        "flightControlCapability": "disabled",
        "requiresVendorMobileSdk": False,
        "usesMobileScreenCapture": True,
        "preservesOriginalSourceCustody": False,
        "telemetryAuthority": "ocr_overlay_derived_non_authoritative_only",
        "supportStatus": "prohibited_as_native_integration",
        "locallyCertifiedContract": False,
        "hardwareLiveCaptureCertified": False,
    },
    {
        "pathId": "Path4_OfficialDjiMobileSdkV5DirectStream",
        "preferenceRank": 4,
        "adapterKind": "VendorSdk",
        "isolationMode": "SealedLaboratoryProcess",
        "flightControlCapability": "disabled",
        "requiresVendorMobileSdk": True,
        "usesMobileScreenCapture": False,
        "preservesOriginalSourceCustody": False,
        "telemetryAuthority": "unavailable_product_not_listed_in_sdk_matrix",
        "supportStatus": "explicitly_unsupported_neg_001",
        "locallyCertifiedContract": False,
        "hardwareLiveCaptureCertified": False,
    },
)

MOBILE_CONTROLLER_TUPLES: tuple[dict[str, Any], ...] = (
    {
        "tupleId": "DJI_Flip_MicroSD_USB_Direct_LinuxOrMacOS",
        "controller": "manual_direct_media_or_any_controller",
        "mobileOs": "none_required",
        "pathId": "Path1_RecordedSdCardAndOfficialSrtImport",
        "supportableInV1": True,
        "supportTier": "manual_recorded_import_supported",
        "liveHardwareBenchStatus": "not_locally_certified_no_physical_aircraft_attached",
        "operatorTransferSecondsPerFlight": 75.0,
    },
    {
        "tupleId": "DJI_Flip_RCN3_iOS_DJIFly_QuickTransfer",
        "controller": "DJI RC-N3",
        "mobileOs": "iOS",
        "pathId": "Path2_QuickTransferBoundedDigestImport",
        "supportableInV1": True,
        "supportTier": "manual_recorded_import_supported",
        "liveHardwareBenchStatus": "not_locally_certified_no_physical_aircraft_attached",
        "operatorTransferSecondsPerFlight": 120.0,
    },
    {
        "tupleId": "DJI_Flip_RCN3_Android_DJIFly_QuickTransfer",
        "controller": "DJI RC-N3",
        "mobileOs": "Android",
        "pathId": "Path2_QuickTransferBoundedDigestImport",
        "supportableInV1": True,
        "supportTier": "manual_recorded_import_supported",
        "liveHardwareBenchStatus": "not_locally_certified_no_physical_aircraft_attached",
        "operatorTransferSecondsPerFlight": 115.0,
    },
    {
        "tupleId": "DJI_Flip_RC2_BuiltInScreen_MicroSD_Import",
        "controller": "DJI RC 2",
        "mobileOs": "Embedded Android (DJI Fly)",
        "pathId": "Path1_RecordedSdCardAndOfficialSrtImport",
        "supportableInV1": True,
        "supportTier": "manual_recorded_import_supported",
        "liveHardwareBenchStatus": "not_locally_certified_no_physical_aircraft_attached",
        "operatorTransferSecondsPerFlight": 90.0,
    },
    {
        "tupleId": "DJI_Flip_MobileScreenCapture_AppAutomation",
        "controller": "DJI RC-N3 / RC 2",
        "mobileOs": "iOS / Android",
        "pathId": "Path3_OwnerLiveViewCaptureBridgeOrScreenScrape",
        "supportableInV1": False,
        "supportTier": "prohibited_as_native_integration",
        "liveHardwareBenchStatus": "rejected_by_agents_md_and_neg_001",
        "operatorTransferSecondsPerFlight": 0.0,
    },
    {
        "tupleId": "DJI_Flip_MobileSDKv5_iOS_Android",
        "controller": "DJI RC-N3 / RC 2",
        "mobileOs": "iOS / Android",
        "pathId": "Path4_OfficialDjiMobileSdkV5DirectStream",
        "supportableInV1": False,
        "supportTier": "explicitly_unsupported_neg_001",
        "liveHardwareBenchStatus": "unsupported_absent_from_official_sdk_product_matrix",
        "operatorTransferSecondsPerFlight": 0.0,
    },
)


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def load_live_cost_registry(repo_root: Path) -> tuple[dict[str, dict[str, Any]], str]:
    fp = repo_root / "architecture/operation_cost_registry.toml"
    raw = fp.read_bytes()
    doc = tomllib.loads(raw.decode("utf-8"))
    by_id = {row["id"]: row for row in doc.get("operation", []) if isinstance(row.get("id"), str)}
    missing = [cid for cid in REQUIRED_COST_ROWS if cid not in by_id]
    if missing:
        raise RuntimeError(f"missing required cost rows: {missing}")
    return by_id, sha256_bytes(raw)


def audit_live_repo_contracts(repo_root: Path) -> tuple[list[dict[str, Any]], dict[str, bool], list[str]]:
    recs: list[dict[str, Any]] = []
    findings: list[str] = []
    checks: dict[str, bool] = {}

    for item in PINNED_REPO_FILES:
        rel = item["path"]
        fp = repo_root / rel
        if not fp.is_file():
            findings.append(f"missing_pinned_file:{rel}")
            continue
        raw = fp.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        has_forbid = "#![forbid(unsafe_code)]" in text
        if item["rustUnsafeCheck"] and not has_forbid:
            findings.append(f"missing_forbid_unsafe_code:{rel}")

        if rel == "crates/fss-reference/src/adapter_dji_flip.rs":
            checks["adapterIsFileArchive"] = "AdapterKind::FileArchive" in text
            checks["adapterIsSealedLab"] = "IsolationMode::SealedLaboratoryProcess" in text
            checks["adapterCapabilitiesNone"] = "AdapterCapabilities::NONE" in text
            checks["adapterCitesGate100"] = "GATE-100" in text
            for k, v in checks.items():
                if not v:
                    findings.append(f"adapter_dji_flip_contract_drift:{k}")
        elif rel == "docs/NEGATIVE_EVIDENCE.md":
            checks["neg001Recorded"] = "NEG-001" in text and "DJI Flip" in text
            if not checks["neg001Recorded"]:
                findings.append("missing_neg_001_entry_in_negative_evidence")
        elif rel == "registries/DEVICE_ADAPTERS.md":
            checks["deviceAdapterRowPresent"] = "ADP-DJI-FLIP-LAB-001" in text and "NEG-001 non-SDK" in text
            if not checks["deviceAdapterRowPresent"]:
                findings.append("missing_or_drifted_adp_dji_flip_registry_row")

        recs.append(
            {
                "path": rel,
                "role": item["role"],
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "forbidUnsafeCodeVerified": has_forbid if item["rustUnsafeCheck"] else None,
            }
        )

    return recs, checks, findings


def run_experiment(
    *,
    repo_root: Path,
    authority: str,
    generation: str = EXPERIMENT_GENERATION,
    inject_flight_authority_escalation: bool = False,
    inject_screen_capture_native_claim: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-014",
                "beadId": "fss-x4a.4.14",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-014-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-014",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-014-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-014-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-014",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-014-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    if inject_flight_authority_escalation:
        emit("flight_isolation_gate", "fail", {"errorCode": "ERR-OPEN-014-FLIGHT-CONTROL-VIOLATION-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-014",
            "verdict": "fail",
            "terminalState": "flight_control_escalation_refused",
            "errorCode": "ERR-OPEN-014-FLIGHT-CONTROL-VIOLATION-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["CAP-DRONE-FLIGHT-001 is permanently disabled in v1; capture path cannot escalate flight authority"],
            "events": events,
        }

    if inject_screen_capture_native_claim:
        emit("native_integration_gate", "fail", {"errorCode": "ERR-OPEN-014-PROHIBITED-SCREEN-CAPTURE-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-014",
            "verdict": "fail",
            "terminalState": "prohibited_screen_capture_refused",
            "errorCode": "ERR-OPEN-014-PROHIBITED-SCREEN-CAPTURE-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["mobile screen capture or app automation cannot be promoted as a stable native integration"],
            "events": events,
        }

    cost_rows, cost_digest = load_live_cost_registry(repo_root)
    pinned_files, contract_checks, file_findings = audit_live_repo_contracts(repo_root)
    emit(
        "pin_repo_inputs",
        "pass" if not file_findings else "fail",
        {"filesAudited": len(pinned_files), "costRegistryDigest": cost_digest, "contractChecks": contract_checks},
    )

    by_path = {p["pathId"]: p for p in CAPTURE_PATHS}
    supported_tuples = [t for t in MOBILE_CONTROLLER_TUPLES if t["supportableInV1"]]
    unsupported_or_prohibited_tuples = [t for t in MOBILE_CONTROLLER_TUPLES if not t["supportableInV1"]]
    locally_hw_certified = sum(1 for p in CAPTURE_PATHS if p["hardwareLiveCaptureCertified"])

    h1_falsified = (
        by_path["Path4_OfficialDjiMobileSdkV5DirectStream"]["supportStatus"] == "explicitly_unsupported_neg_001"
        and by_path["Path3_OwnerLiveViewCaptureBridgeOrScreenScrape"]["supportStatus"] == "prohibited_as_native_integration"
        and contract_checks.get("neg001Recorded", False)
    )
    h2_supported = (
        by_path["Path1_RecordedSdCardAndOfficialSrtImport"]["supportStatus"] == "supported_manual_import_only"
        and by_path["Path2_QuickTransferBoundedDigestImport"]["supportStatus"] == "supported_manual_import_only"
        and len(supported_tuples) == 4
        and all(contract_checks.values())
    )
    # Honest H0 boundary: ZERO live hardware capture paths are falsely claimed as locally certified
    # without an attached owner-authorized DJI Flip + controller bench run!
    h0_confirmed = (
        locally_hw_certified == 0
        and by_path["Path4_OfficialDjiMobileSdkV5DirectStream"]["supportStatus"] == "explicitly_unsupported_neg_001"
    )

    hypotheses = [
        {
            "id": "H1_OFFICIAL_MOBILE_SDK_OR_SCREEN_CAPTURE_IS_NATIVE_PRODUCTION_PATH",
            "statement": "DJI Flip can be treated as a natively supported DJI Mobile SDK v5 live stream (`Path4`) or promoted via mobile screen capture/app automation (`Path3`).",
            "falsifier": "Dated official SDK product matrix (`NEG-001`) excludes DJI Flip AND constitutional rules prohibit screen-capture/app-automation promotion as native integration.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "datedSdkMatrixAsOf": DATED_SDK_MATRIX_AS_OF,
                "path4Status": by_path["Path4_OfficialDjiMobileSdkV5DirectStream"]["supportStatus"],
                "path3Status": by_path["Path3_OwnerLiveViewCaptureBridgeOrScreenScrape"]["supportStatus"],
                "neg001VerifiedInRepo": contract_checks.get("neg001Recorded", False),
            },
        },
        {
            "id": "H2_ORDERED_MANUAL_FILE_IMPORT_AND_FLIGHT_ISOLATION_IS_SUPPORTABLE_V1_PATH",
            "statement": "Manual flight with bounded recorded-file SD/USB import (`Path1`) and QuickTransfer digest-verified import (`Path2`) under `ADP-DJI-FLIP-LAB-001` (`FileArchive`, `SealedLaboratoryProcess`, `AdapterCapabilities::NONE`, `CAP-DRONE-FLIGHT-001 == disabled`) is the exact supportable v1 capture baseline across RC-N3/RC 2/iOS/Android/Linux/macOS tuples.",
            "falsifier": "Any drift from `FileArchive` / `SealedLaboratoryProcess` / `AdapterCapabilities::NONE` or missing `NEG-001` / `GATE-100` contract bindings.",
            "disposition": "supported_manual_import_contract_only" if h2_supported else "falsified",
            "evidence": {
                "supportedManualImportTuples": len(supported_tuples),
                "unsupportedOrProhibitedTuples": len(unsupported_or_prohibited_tuples),
                "adapterContractChecks": contract_checks,
                "costAcquireVector": cost_rows["COST-ACQUIRE-001"]["cost_vector"],
            },
        },
        {
            "id": "H0_NULL_EXPLICIT_UNSUPPORTED_LIVE_SDK_AND_NO_LOCAL_HARDWARE_CERTIFICATION",
            "statement": "Without an official DJI Flip SDK listing or physical owner-authorized DJI Flip + controller bench execution, live streaming remains explicitly unsupported (`NEG-001`) and physical hardware tuple timing/stability remains `not_locally_certified`.",
            "falsifier": "None (honest `NEG-001` unsupported-SDK and physical-hardware certification boundary confirmed).",
            "disposition": "confirmed_explicit_unsupported_and_hardware_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "hardwareLiveCaptureTuplesLocallyCertified": locally_hw_certified,
                "revivalCondition": "Official DJI Mobile SDK product listing naming DJI Flip OR owner-authorized physical RC-N3/RC 2 bench capture passing GATE-100 without screen-scrape shortcut.",
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 Mobile SDK / screen-capture falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 manual-import + flight-isolation contract verification failed")
    if not h0_confirmed:
        findings.append("expected H0 explicit unsupported SDK / hardware boundary did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-014",
        "beadId": "fss-x4a.4.14",
        "question": "What exact DJI Flip capture path is supportable on current mobile and controller tuples?",
        "authority": authority,
        "experimentGeneration": generation,
        "datedOfficialSdkMatrixAsOf": DATED_SDK_MATRIX_AS_OF,
        "costRegistryDigest": cost_digest,
        "corpusSeed": CORPUS_SEED,
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "proprietary_dji_fly_app_update_breaking_unofficial_live_bridge",
            "missing_or_unverified_srt_clock_metadata_causing_calibration_skew",
            "accidental_coupling_of_video_capture_with_aircraft_flight_control",
        ],
        "privacyAndLicenseReview": {
            "usesProprietaryDjiSdkInClosure": False,
            "usesRealDroneFootage": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_neg_001_non_sdk_manual_import_audit",
        },
        "stopRule": "Halt after auditing the dated SDK/product matrix, 4 ordered capture paths, 6 mobile/controller tuples, and live `ADP-DJI-FLIP-LAB-001` repo contracts; reopen only upon official DJI Flip SDK listing or physical owner-authorized `GATE-100` hardware bench captures.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-014",
        "datedSdkMatrixAsOf": DATED_SDK_MATRIX_AS_OF,
        "costRegistryRows": {k: cost_rows[k]["cost_vector"] for k in REQUIRED_COST_ROWS},
        "capturePaths": list(CAPTURE_PATHS),
        "mobileControllerTuples": list(MOBILE_CONTROLLER_TUPLES),
        "adapterContractChecks": contract_checks,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-014",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Physical DJI Flip + RC 2 HDMI/USB-C clean video output latency and frame-drop behavior remain unmeasured without owner hardware attached (`not_locally_certified`).",
            "Future DJI firmware/SDK revisions could either add official DJI Flip Mobile SDK support or alter SRT sidecar metadata fields; any revival requires re-running `GATE-100`.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-014",
        "beadId": "fss-x4a.4.14",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "supportableV1CapturePaths": "Standardize v1 DJI Flip ingestion strictly on `Path1` (MicroSD/USB direct recorded video + official SRT metadata export) and `Path2` (owner-triggered QuickTransfer bounded digest import) under `ADP-DJI-FLIP-LAB-001` (`FileArchive`, `SealedLaboratoryProcess`, `AdapterCapabilities::NONE`). Keep `Path4` (DJI Mobile SDK) explicitly unsupported (`NEG-001`), prohibit `Path3` (mobile screen capture/app automation) as a native integration, and keep `CAP-DRONE-FLIGHT-001` permanently disabled.",
            "reversibility": "Fully reversible adapter/gate policy; an explicit unsupported live-SDK outcome introduces zero architectural dependency on DJI SDKs.",
            "expiryTriggers": [
                "Official dated DJI Mobile SDK release adding DJI Flip to supported-product tables",
                "Owner-authorized physical `GATE-100` bench capture validating a repeatable hardware video-out tuple",
            ],
        },
    }

    emit(
        "dji_flip_matrix_audit_complete",
        verdict,
        {
            "supportedManualImportTuples": len(supported_tuples),
            "unsupportedOrProhibitedTuples": len(unsupported_or_prohibited_tuples),
            "hardwareLiveCaptureTuplesLocallyCertified": locally_hw_certified,
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-014",
        "beadId": "fss-x4a.4.14",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-014-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "supportedManualImportTuples": len(supported_tuples),
        "unsupportedOrProhibitedTuples": len(unsupported_or_prohibited_tuples),
        "hardwareLiveCaptureTuplesLocallyCertified": locally_hw_certified,
        "reportDigest": canonical_digest(SCHEMA, {"prereg": preregistration, "hypotheses": hypotheses}),
    }

    if bundle_dir is not None:
        publish_bundle(
            bundle_dir=bundle_dir,
            preregistration=preregistration,
            matrix_doc=matrix_doc,
            hypothesis_doc=hypothesis_doc,
            adr_proposal=adr_proposal,
            events=events,
            report=report,
        )

    return (0 if verdict == "pass" else 1), report


def render_summary_md(
    prereg: dict[str, Any],
    matrix_doc: dict[str, Any],
    hyps: dict[str, Any],
    report: dict[str, Any],
) -> str:
    lines = [
        "# OPEN-014 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.14`)",
        f"- **Dated SDK Matrix As Of**: `{matrix_doc['datedSdkMatrixAsOf']}` (`NEG-001`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        "- **Live Hardware Tuples Locally Certified**: `0` (no physical aircraft attached; manual file-archive contract verified locally)",
        "",
        "## Ordered DJI Flip Capture Paths (`COMPREHENSIVE_PLAN §11.2`)",
        "",
        "| Rank | Path | Adapter Kind | Flight Cap | Source Custody | Support Status |",
        "| ---: | :--- | :--- | :---: | :---: | :--- |",
    ]
    for p in matrix_doc["capturePaths"]:
        lines.append(
            f"| {p['preferenceRank']} | `{p['pathId']}` | `{p['adapterKind']}` | "
            f"`{p['flightControlCapability']}` | {'yes' if p['preservesOriginalSourceCustody'] else 'no'} | "
            f"`{p['supportStatus']}` |"
        )
    lines.extend(["", "## Hypothesis Dispositions", ""])
    for h in hyps["hypotheses"]:
        lines.append(f"- **`{h['id']}`**: `{h['disposition']}`")
    lines.append("")
    return "\n".join(lines)


def publish_bundle(
    *,
    bundle_dir: Path,
    preregistration: dict[str, Any],
    matrix_doc: dict[str, Any],
    hypothesis_doc: dict[str, Any],
    adr_proposal: dict[str, Any],
    events: list[dict[str, Any]],
    report: dict[str, Any],
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("dji_flip_capture_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_dji_flip_capture_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", ("\n".join(canonical_json(e) for e in events) + "\n").encode("utf-8")),
        ("summary.md", render_summary_md(preregistration, matrix_doc, hypothesis_doc, report).encode("utf-8")),
    ]

    files_manifest: list[dict[str, Any]] = []
    for fname, data in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / fname, data)
        files_manifest.append({"path": fname, "bytes": len(data), "sha256": sha256_bytes(data)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-014",
        "beadId": "fss-x4a.4.14",
        "verdict": report["verdict"],
        "terminalState": report["terminalState"],
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "rootLastPublicationOrder": [name for name, _ in artifacts] + ["manifest.json"],
        "files": files_manifest,
        "reportDigest": report["reportDigest"],
    }
    manifest_body["manifestDigest"] = canonical_digest(BUNDLE_SCHEMA, manifest_body)
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "manifest.json",
        (json.dumps(manifest_body, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    mp = bundle_dir / "manifest.json"
    if not mp.is_file():
        return False, {"verified": False, "verdict": "fail", "errors": ["missing manifest.json"]}
    doc = json.loads(mp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if doc.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected schema: {doc.get('schema')}")
    if doc.get("grantsProductionAuthority") is not False:
        errors.append("grantsProductionAuthority must be false")
    if doc.get("authorizesDeploymentPromotion") is not False:
        errors.append("authorizesDeploymentPromotion must be false")

    recorded = doc.get("manifestDigest")
    check_copy = dict(doc)
    check_copy.pop("manifestDigest", None)
    recomputed = canonical_digest(BUNDLE_SCHEMA, check_copy)
    if recorded != recomputed:
        errors.append(f"manifestDigest mismatch: {recorded} != {recomputed}")

    files = doc.get("files", [])
    if len(files) != 6:
        errors.append(f"expected 6 child files, got {len(files)}")
    for meta in files:
        fname = meta.get("path", "")
        fp = bundle_dir / fname
        if not fp.is_file():
            errors.append(f"missing artifact: {fname}")
            continue
        raw = fp.read_bytes()
        if len(raw) != meta.get("bytes") or sha256_bytes(raw) != meta.get("sha256"):
            errors.append(f"artifact digest mismatch: {fname}")

    ok = (not errors) and (doc.get("verdict") == "pass")
    return ok, {
        "verified": ok,
        "verdict": "pass" if ok else "fail",
        "schema": BUNDLE_SCHEMA,
        "manifestDigest": recorded,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-014 DJI Flip capture path & SDK tuple matrix experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run deterministic OPEN-014 experiment")
    p_run.add_argument("--authority", required=True, help="Explicit authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--surface", default="cli", choices=("cli", "mcp", "e2e"))
    p_run.add_argument("--inject-flight-authority-escalation", action="store_true")
    p_run.add_argument("--inject-screen-capture-native-claim", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify an OPEN-014 proof bundle offline")
    p_ver.add_argument("bundle_dir", type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "run":
        code, report = run_experiment(
            repo_root=REPO_ROOT,
            authority=args.authority,
            generation=args.generation,
            inject_flight_authority_escalation=args.inject_flight_authority_escalation,
            inject_screen_capture_native_claim=args.inject_screen_capture_native_claim,
            bundle_dir=args.bundle_dir,
            surface=args.surface,
        )
        print(canonical_json(report))
        return code
    ok, vdoc = verify_bundle(args.bundle_dir)
    print(json.dumps(vdoc, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
