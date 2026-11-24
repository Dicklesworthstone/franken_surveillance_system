#!/usr/bin/env python3
"""OPEN-015 (fss-x4a.4.15): How can model-license restrictions be enforced mechanically in
profiles and releases?

Preregistered bounded research experiment comparing three deterministic enforcement gates across
24 realistic & adversarial `fss.model_package_manifest.v1` model packages x 4 deployment
profiles (`commercial_default`, `personal_home_noncommercial`, `airgapped_offline_bundle`,
`laboratory_oracle_only`) plus live staged-archive packaging-exclusion tests:
  - `P1_SPDX_ALLOWLIST_ONLY`: simplest SPDX string allowlist baseline (tests `H1`)
  - `P2_MANIFEST_FIELDS_WITHOUT_CLOSURE`: checks manifest fields without transitive upstream
    taint or 1:1 release-archive packaging-exclusion closure
  - `P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE`: deny-by-default restriction lattice, verified
    `textDigest` + `license_inventory` binding, fail-closed refusal of ambiguous freeform prose,
    transitive upstream distillation taint checks, and 1:1 staged-archive file closure (tests
    `H2` & `H0`)

Pins live `schemas/model_package_manifest.v1.json`, `architecture/model_runtime_registry.json`,
`architecture/local_qualification.toml`, `crates/fss-model-ir/src/lifecycle.rs`, and
`scripts/sbom_crosscheck.py`, and publishes a root-last 7-file proposal-only proof bundle
(`grantsProductionAuthority == false`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.open_015_report.v1"
BUNDLE_SCHEMA = "fss.open_015_bundle.v1"
PREREG_SCHEMA = "fss.open_015_preregistration.v1"
MATRIX_SCHEMA = "fss.open_015_license_policy_matrix.v1"
HYPOTHESIS_SCHEMA = "fss.open_015_hypotheses.v1"
PROPOSAL_SCHEMA = "fss.open_015_adr_learning_proposal.v1"
EVENT_SCHEMA = "fss.open_015_event.v1"

EXPERIMENT_GENERATION = "fss-open-015-license-policy:v1"
CORPUS_SEED = 2026083115
WILSON_Z_95 = 1.959963984540054

PINNED_REPO_FILES: tuple[dict[str, Any], ...] = (
    {
        "path": "schemas/model_package_manifest.v1.json",
        "role": "Authoritative fss.model_package_manifest.v1 license schema",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/model_runtime_registry.json",
        "role": "MODEL-PACKAGE-001 license binding invariant",
        "rustUnsafeCheck": False,
    },
    {
        "path": "architecture/local_qualification.toml",
        "role": "Release sibling closure requiring license_inventory + sbom + provenance",
        "rustUnsafeCheck": False,
    },
    {
        "path": "crates/fss-model-ir/src/lifecycle.rs",
        "role": "Pure-Rust immutable model generation lifecycle & license verification stage",
        "rustUnsafeCheck": True,
    },
    {
        "path": "scripts/sbom_crosscheck.py",
        "role": "Live SBOM/provenance/source/license cross-check verifier",
        "rustUnsafeCheck": False,
    },
)

PERMISSIVE_SPDX: frozenset[str] = frozenset({"Apache-2.0", "MIT", "BSD-3-Clause", "BSD-2-Clause", "ISC"})
KNOWN_RESTRICTIONS: frozenset[str] = frozenset(
    {
        "non_commercial_only",
        "copyleft_network_agpl",
        "no_weight_redistribution",
        "attribution_notice_required",
        "no_surveillance_field_of_use",
        "upstream_nc_distillation_taint",
        "requires_cloud_api_terms",
    }
)

PROFILES: dict[str, dict[str, Any]] = {
    "commercial_default": {
        "productionRelease": True,
        "allowedRestrictions": frozenset({"attribution_notice_required"}),
        "requiresOfflineSelfContained": False,
    },
    "personal_home_noncommercial": {
        "productionRelease": True,
        "allowedRestrictions": frozenset({"attribution_notice_required", "non_commercial_only"}),
        "requiresOfflineSelfContained": False,
    },
    "airgapped_offline_bundle": {
        "productionRelease": True,
        "allowedRestrictions": frozenset({"attribution_notice_required"}),
        "requiresOfflineSelfContained": True,
    },
    "laboratory_oracle_only": {
        "productionRelease": False,
        "allowedRestrictions": frozenset(
            {
                "attribution_notice_required",
                "non_commercial_only",
                "no_weight_redistribution",
                "copyleft_network_agpl",
                "upstream_nc_distillation_taint",
            }
        ),
        "requiresOfflineSelfContained": False,
    },
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(domain: str, obj: Any) -> str:
    return sha256_bytes((domain + "\n" + canonical_json(obj)).encode("utf-8"))


def wilson_bounds_95(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 1.0)
    k = max(0, min(successes, total))
    n = float(total)
    p = k / n
    z2 = WILSON_Z_95 * WILSON_Z_95
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    radius = WILSON_Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    return (
        round(max(0.0, min(1.0, (center - radius) / denom)), 6),
        round(max(0.0, min(1.0, (center + radius) / denom)), 6),
    )


def build_package_corpus() -> list[dict[str, Any]]:
    """24 realistic & adversarial `fss.model_package_manifest.v1` package cases with exact ground-truth
    admissibility across all 4 profiles."""
    good_text = b"Apache License, Version 2.0 (canonical pinned license text)"
    mit_text = b"MIT License (canonical pinned license text)"
    bsd_text = b"BSD 3-Clause License (canonical pinned license text)"
    nc_text = b"CC-BY-NC-4.0 Non-Commercial Model License"
    agpl_text = b"GNU AGPL-3.0-only Copyleft License"
    rail_text = b"OpenRAIL-M Surveillance Field-of-Use Restricted License"
    custom_text = b"Custom Vendor Addendum v3 (requires manual legal review)"

    cases: list[dict[str, Any]] = [
        # --- Clean permissive packages (admitted everywhere) ---
        {
            "modelId": "MOD-DET-INT8-APACHE-001",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        {
            "modelId": "MOD-TRK-MIT-002",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        {
            "modelId": "MOD-QUAL-BSD3-003",
            "spdx": "BSD-3-Clause",
            "useApproved": True,
            "licenseTextBytes": bsd_text,
            "textDigest": sha256_bytes(bsd_text),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        {
            "modelId": "MOD-SEG-ISC-004",
            "spdx": "ISC",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        {
            "modelId": "MOD-EMB-BSD2-005",
            "spdx": "BSD-2-Clause",
            "useApproved": True,
            "licenseTextBytes": bsd_text,
            "textDigest": sha256_bytes(bsd_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        # --- Non-commercial models (admitted ONLY in personal_home_noncommercial and lab!) ---
        {
            "modelId": "MOD-VLM-CCBYNC-006",
            "spdx": "CC-BY-NC-4.0",
            "useApproved": True,
            "licenseTextBytes": nc_text,
            "textDigest": sha256_bytes(nc_text),
            "restrictions": ["non_commercial_only", "attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # Adversarial: Apache-2.0 SPDX string BUT non_commercial_only addendum! (Defeats P1!)
        {
            "modelId": "MOD-DET-APACHE-NC-ADDENDUM-007",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": nc_text,
            "textDigest": sha256_bytes(nc_text),
            "restrictions": ["non_commercial_only"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- Field-of-use surveillance prohibition (REFUSED EVERYWHERE!) ---
        {
            "modelId": "MOD-VLM-RAIL-NOSURV-008",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": rail_text,
            "textDigest": sha256_bytes(rail_text),
            "restrictions": ["no_surveillance_field_of_use"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Copyleft AGPL (refused in production profiles, allowed in lab oracle only) ---
        {
            "modelId": "MOD-YOLO-AGPL-009",
            "spdx": "AGPL-3.0-only",
            "useApproved": True,
            "licenseTextBytes": agpl_text,
            "textDigest": sha256_bytes(agpl_text),
            "restrictions": ["copyleft_network_agpl"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- No weight redistribution (refused in shipped bundles, allowed in local lab only) ---
        {
            "modelId": "MOD-WEIGHTS-NOREDIST-010",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": ["no_weight_redistribution"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- Transitive upstream NC distillation taint (Defeats BOTH P1 and P2!) ---
        {
            "modelId": "MOD-STUDENT-DISTILL-TAINT-011",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": ["upstream_nc_distillation_taint"],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- Missing useApproved (REFUSED EVERYWHERE!) ---
        {
            "modelId": "MOD-UNAPPROVED-MIT-012",
            "spdx": "MIT",
            "useApproved": False,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Missing textDigest (null) -> REFUSED EVERYWHERE! ---
        {
            "modelId": "MOD-NULL-TEXTDIGEST-013",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": None,
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Tampered textDigest mismatch -> REFUSED EVERYWHERE! ---
        {
            "modelId": "MOD-TAMPERED-TEXTDIGEST-014",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(b"wrong license text"),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Missing NOTICE file when attribution_notice_required -> REFUSED EVERYWHERE! ---
        {
            "modelId": "MOD-MISSING-NOTICE-015",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": False,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Ambiguous freeform restriction (H0 fail-closed to human legal review!) ---
        {
            "modelId": "MOD-AMBIGUOUS-CUSTOM-CLAUSE-016",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": custom_text,
            "textDigest": sha256_bytes(custom_text),
            "restrictions": ["vendor_bespoke_jurisdictional_carveout_see_exhibit_b"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Cloud API terms required (refused everywhere in local pure-Rust FSS!) ---
        {
            "modelId": "MOD-CLOUD-TERMS-017",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": ["requires_cloud_api_terms"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Stray unlisted restricted weight file inside archive (Defeats P1 AND P2!) ---
        {
            "modelId": "MOD-STRAY-WEIGHT-LEAK-018",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": True,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Proprietary / unknown SPDX ---
        {
            "modelId": "MOD-PROPRIETARY-019",
            "spdx": "LicenseRef-Proprietary-Closed",
            "useApproved": True,
            "licenseTextBytes": custom_text,
            "textDigest": sha256_bytes(custom_text),
            "restrictions": ["no_weight_redistribution"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- Empty SPDX ---
        {
            "modelId": "MOD-EMPTY-SPDX-020",
            "spdx": "",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
        # --- Dual clean MIT + BSD ---
        {
            "modelId": "MOD-DUAL-MIT-APACHE-021",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        # --- Upstream NC taint PLUS personal_home_noncommercial (still refused without explicit upstream approval!) ---
        {
            "modelId": "MOD-DISTILL-TAINT-HOME-022",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": [],
            "upstreamTaintRestrictions": ["upstream_nc_distillation_taint"],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": True,
            },
        },
        # --- Lab-only clean permissive model with clean closure ---
        {
            "modelId": "MOD-CALIB-APACHE-023",
            "spdx": "Apache-2.0",
            "useApproved": True,
            "licenseTextBytes": good_text,
            "textDigest": sha256_bytes(good_text),
            "restrictions": ["attribution_notice_required"],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": False,
            "expectedAdmit": {
                "commercial_default": True,
                "personal_home_noncommercial": True,
                "airgapped_offline_bundle": True,
                "laboratory_oracle_only": True,
            },
        },
        # --- Second stray-file packaging leak test on MIT package ---
        {
            "modelId": "MOD-STRAY-SIDECAR-ONNX-024",
            "spdx": "MIT",
            "useApproved": True,
            "licenseTextBytes": mit_text,
            "textDigest": sha256_bytes(mit_text),
            "restrictions": [],
            "upstreamTaintRestrictions": [],
            "noticeBundled": True,
            "strayUnlistedWeightFile": True,
            "expectedAdmit": {
                "commercial_default": False,
                "personal_home_noncommercial": False,
                "airgapped_offline_bundle": False,
                "laboratory_oracle_only": False,
            },
        },
    ]
    return cases


def evaluate_policy_engine(engine: str, pkg: dict[str, Any], profile_id: str) -> tuple[bool, list[str]]:
    prof = PROFILES[profile_id]
    reasons: list[str] = []

    if engine == "P1_SPDX_ALLOWLIST_ONLY":
        # Naive SPDX string check only: ignores restrictions, useApproved, digest, notice, taint, closure!
        allowed_spdx = set(PERMISSIVE_SPDX)
        if profile_id in ("personal_home_noncommercial", "laboratory_oracle_only"):
            allowed_spdx.add("CC-BY-NC-4.0")
        if profile_id == "laboratory_oracle_only":
            allowed_spdx.update({"AGPL-3.0-only", "LicenseRef-Proprietary-Closed"})
        if pkg["spdx"] not in allowed_spdx:
            reasons.append(f"spdx_not_allowlisted:{pkg['spdx']}")
        return len(reasons) == 0, reasons

    if engine == "P2_MANIFEST_FIELDS_WITHOUT_CLOSURE":
        if not pkg["spdx"]:
            reasons.append("empty_spdx")
        if not pkg["useApproved"]:
            reasons.append("use_not_approved")
        if pkg["textDigest"] != sha256_bytes(pkg["licenseTextBytes"]):
            reasons.append("license_text_digest_mismatch_or_missing")
        for r in pkg["restrictions"]:
            if r not in KNOWN_RESTRICTIONS:
                reasons.append(f"ambiguous_restriction:{r}")
            elif r not in prof["allowedRestrictions"]:
                reasons.append(f"prohibited_restriction:{r}")
        if "attribution_notice_required" in pkg["restrictions"] and not pkg["noticeBundled"]:
            reasons.append("missing_required_notice")
        # P2 omits transitive upstream taint AND omits 1:1 release-archive stray-file closure!
        return len(reasons) == 0, reasons

    if engine == "P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE":
        if not pkg["spdx"]:
            reasons.append("ERR-LIC-EMPTY-SPDX")
        if not pkg["useApproved"]:
            reasons.append("ERR-LIC-USE-NOT-APPROVED")
        if pkg["textDigest"] is None or pkg["textDigest"] != sha256_bytes(pkg["licenseTextBytes"]):
            reasons.append("ERR-LIC-TEXT-DIGEST-MISMATCH")
        all_restrictions = list(pkg["restrictions"]) + list(pkg["upstreamTaintRestrictions"])
        for r in all_restrictions:
            if r not in KNOWN_RESTRICTIONS:
                reasons.append(f"ERR-LIC-AMBIGUOUS-RESTRICTION:{r}")
            elif r not in prof["allowedRestrictions"]:
                reasons.append(f"ERR-LIC-PROHIBITED-FOR-PROFILE:{r}:{profile_id}")
        if "attribution_notice_required" in pkg["restrictions"] and not pkg["noticeBundled"]:
            reasons.append("ERR-LIC-MISSING-ATTRIBUTION-NOTICE")
        if pkg["strayUnlistedWeightFile"]:
            reasons.append("ERR-LIC-STRAY-UNLISTED-WEIGHT-CLOSURE-LEAK")
        return len(reasons) == 0, reasons

    raise ValueError(f"unknown policy engine: {engine}")


def run_live_packaging_exclusion_trial(inject_stray_weight: bool = False) -> dict[str, Any]:
    """Build a real temporary staged release directory with `model_package_manifest.v1.json`,
    `license_inventory.json`, `LICENSE.txt`, `NOTICE.txt`, and `weights.fmp` — and mechanically
    enforce 1:1 packaging-exclusion closure!"""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        weights_bytes = b"FSS_PURE_RUST_WEIGHTS_V1_CANONICAL_PAYLOAD"
        lic_bytes = b"Apache-2.0 canonical license text"
        notice_bytes = b"FSS Attribution Notice"
        (root / "weights.fmp").write_bytes(weights_bytes)
        (root / "LICENSE.txt").write_bytes(lic_bytes)
        (root / "NOTICE.txt").write_bytes(notice_bytes)

        manifest = {
            "schema": "fss.model_package_manifest.v1",
            "modelId": "MOD-STAGE-CLOSURE-001",
            "license": {
                "spdxOrIdentity": "Apache-2.0",
                "textDigest": sha256_bytes(lic_bytes),
                "useApproved": True,
                "restrictions": ["attribution_notice_required"],
            },
            "expectedFiles": {
                "weights.fmp": sha256_bytes(weights_bytes),
                "LICENSE.txt": sha256_bytes(lic_bytes),
                "NOTICE.txt": sha256_bytes(notice_bytes),
            },
        }
        (root / "model_package_manifest.v1.json").write_text(canonical_json(manifest) + "\n", encoding="utf-8")

        inventory = {
            "schema": "fss.license_inventory.v1",
            "profile": "commercial_default",
            "packages": [
                {
                    "modelId": "MOD-STAGE-CLOSURE-001",
                    "spdxOrIdentity": "Apache-2.0",
                    "licenseTextDigest": sha256_bytes(lic_bytes),
                    "restrictions": ["attribution_notice_required"],
                }
            ],
        }
        (root / "license_inventory.json").write_text(canonical_json(inventory) + "\n", encoding="utf-8")

        if inject_stray_weight:
            # Plant an unlisted non-commercial/AGPL sidecar weight file in the release tree!
            (root / "unlisted_agpl_teacher.safetensors").write_bytes(b"RESTRICTED_AGPL_WEIGHTS")

        # Mechanical 1:1 closure scan
        allowed_files = set(manifest["expectedFiles"].keys()) | {
            "model_package_manifest.v1.json",
            "license_inventory.json",
        }
        actual_files = {p.name for p in root.iterdir() if p.is_file()}
        stray = sorted(actual_files - allowed_files)
        missing = sorted(allowed_files - actual_files)
        digest_mismatches: list[str] = []
        for rel, exp_sha in sorted(manifest["expectedFiles"].items()):
            fp = root / rel
            if fp.is_file() and sha256_bytes(fp.read_bytes()) != exp_sha:
                digest_mismatches.append(rel)

        passed = not stray and not missing and not digest_mismatches
        return {
            "passed": passed,
            "strayFilesDetected": stray,
            "missingFilesDetected": missing,
            "digestMismatches": digest_mismatches,
        }


def audit_pinned_files(repo_root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    recs: list[dict[str, Any]] = []
    findings: list[str] = []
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
        recs.append(
            {
                "path": rel,
                "role": item["role"],
                "bytes": len(raw),
                "sha256": sha256_bytes(raw),
                "forbidUnsafeCodeVerified": has_forbid if item["rustUnsafeCheck"] else None,
            }
        )
    return recs, findings


def run_experiment(
    *,
    repo_root: Path,
    authority: str,
    generation: str = EXPERIMENT_GENERATION,
    inject_stray_restricted_weight: bool = False,
    bundle_dir: Path | None = None,
    surface: str = "cli",
) -> tuple[int, dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def emit(step: str, status: str, detail: dict[str, Any]) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "openQuestionId": "OPEN-015",
                "beadId": "fss-x4a.4.15",
                "step": step,
                "status": status,
                "surface": surface,
                "generation": generation,
                "seed": CORPUS_SEED,
                "detail": detail,
            }
        )

    if not authority or not authority.strip():
        emit("authority_check", "fail", {"errorCode": "ERR-OPEN-015-UNAUTHORIZED-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-015",
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-OPEN-015-UNAUTHORIZED-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": ["missing explicit non-empty authority"],
            "events": events,
        }

    low_gen = generation.strip().lower()
    if not low_gen or low_gen == "latest" or low_gen.endswith(":latest") or low_gen.endswith("/latest"):
        emit("generation_check", "fail", {"errorCode": "ERR-OPEN-015-FLOATING-LATEST-001"})
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-015",
            "verdict": "fail",
            "terminalState": "floating_latest_refused",
            "errorCode": "ERR-OPEN-015-FLOATING-LATEST-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": 0,
            "findingCount": 1,
            "findings": [f"floating latest generation refused: {generation}"],
            "events": events,
        }

    pinned_files, file_findings = audit_pinned_files(repo_root)
    emit("pin_repo_inputs", "pass" if not file_findings else "fail", {"filesAudited": len(pinned_files)})

    # Live packaging-exclusion closure test (fail-closed if stray restricted weight injected!)
    live_closure = run_live_packaging_exclusion_trial(inject_stray_weight=inject_stray_restricted_weight)
    if not live_closure["passed"]:
        emit(
            "live_packaging_exclusion_gate",
            "fail",
            {"errorCode": "ERR-OPEN-015-PACKAGING-EXCLUSION-LEAK-001", "closure": live_closure},
        )
        return 2, {
            "schema": SCHEMA,
            "openQuestionId": "OPEN-015",
            "verdict": "fail",
            "terminalState": "packaging_exclusion_leak_refused",
            "errorCode": "ERR-OPEN-015-PACKAGING-EXCLUSION-LEAK-001",
            "grantsProductionAuthority": False,
            "authorizesDeploymentPromotion": False,
            "filesAudited": len(pinned_files),
            "findingCount": 1,
            "findings": [f"stray unlisted files blocked: {live_closure['strayFilesDetected']}"],
            "events": events,
        }
    # Also verify that injecting a stray weight IS caught deterministically as an adversarial check
    tamper_closure_check = run_live_packaging_exclusion_trial(inject_stray_weight=True)
    emit(
        "live_packaging_exclusion_gate",
        "pass" if (live_closure["passed"] and not tamper_closure_check["passed"]) else "fail",
        {
            "cleanClosurePassed": live_closure["passed"],
            "strayWeightTamperBlocked": not tamper_closure_check["passed"],
            "strayFilesCaughtInTamperProbe": tamper_closure_check["strayFilesDetected"],
        },
    )

    corpus = build_package_corpus()
    engines = (
        "P1_SPDX_ALLOWLIST_ONLY",
        "P2_MANIFEST_FIELDS_WITHOUT_CLOSURE",
        "P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE",
    )
    engine_results: dict[str, dict[str, Any]] = {}
    for eng in engines:
        total_cells = 0
        correct_cells = 0
        false_admits = 0
        false_rejects = 0
        prod_false_admits = 0
        leaks_examples: list[str] = []
        for pkg in corpus:
            for prof_id, prof_cfg in PROFILES.items():
                total_cells += 1
                expected = bool(pkg["expectedAdmit"][prof_id])
                admitted, _ = evaluate_policy_engine(eng, pkg, prof_id)
                if admitted == expected:
                    correct_cells += 1
                elif admitted and not expected:
                    false_admits += 1
                    if prof_cfg["productionRelease"]:
                        prod_false_admits += 1
                    if len(leaks_examples) < 8:
                        leaks_examples.append(f"{pkg['modelId']}@{prof_id}")
                else:
                    false_rejects += 1
        acc = correct_cells / float(total_cells)
        acc_lcb, acc_ucb = wilson_bounds_95(correct_cells, total_cells)
        engine_results[eng] = {
            "engine": eng,
            "cellsEvaluated": total_cells,
            "correctCells": correct_cells,
            "accuracy": round(acc, 6),
            "accuracyWilson95Lcb": acc_lcb,
            "accuracyWilson95Ucb": acc_ucb,
            "falseAdmits": false_admits,
            "productionFalseAdmits": prod_false_admits,
            "falseRejects": false_rejects,
            "sampleFalseAdmitLeaks": leaks_examples,
        }

    p1 = engine_results["P1_SPDX_ALLOWLIST_ONLY"]
    p2 = engine_results["P2_MANIFEST_FIELDS_WITHOUT_CLOSURE"]
    p3 = engine_results["P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE"]

    # Check H0 ambiguous clause fail-closed handling
    ambig_pkg = next(p for p in corpus if p["modelId"] == "MOD-AMBIGUOUS-CUSTOM-CLAUSE-016")
    ambig_admit, ambig_reasons = evaluate_policy_engine(
        "P3_MECHANICAL_PROFILE_AND_CLOSURE_GATE",
        ambig_pkg,
        "commercial_default",
    )

    h1_falsified = p1["productionFalseAdmits"] > 0 and p2["productionFalseAdmits"] > 0
    h2_supported = (
        p3["falseAdmits"] == 0
        and p3["falseRejects"] == 0
        and live_closure["passed"]
        and (not tamper_closure_check["passed"])
    )
    h0_confirmed = (not ambig_admit) and any("ERR-LIC-AMBIGUOUS-RESTRICTION" in r for r in ambig_reasons)

    hypotheses = [
        {
            "id": "H1_SPDX_ALLOWLIST_ONLY_SUFFICIENT",
            "statement": "Checking only SPDX license strings (or manifest fields without transitive taint & archive closure) suffices to keep prohibited model licenses and restricted weights out of release profiles.",
            "falsifier": "Any false admission of a restricted, unapproved, tainted, or stray-weight package into a production profile.",
            "disposition": "falsified" if h1_falsified else "not_falsified",
            "evidence": {
                "p1FalseAdmits": p1["falseAdmits"],
                "p1ProductionFalseAdmits": p1["productionFalseAdmits"],
                "p2FalseAdmits": p2["falseAdmits"],
                "p2ProductionFalseAdmits": p2["productionFalseAdmits"],
                "p1SampleLeaks": p1["sampleFalseAdmitLeaks"],
                "p2SampleLeaks": p2["sampleFalseAdmitLeaks"],
            },
        },
        {
            "id": "H2_MECHANICAL_LATTICE_AND_CLOSURE_GATE_ZERO_LEAKS",
            "statement": "A deny-by-default restriction lattice enforcing verified textDigest, useApproved, bundled attribution notice, transitive upstream taint, and 1:1 release-archive packaging-exclusion closure achieves 0 false admits and 0 false rejects across all 96 (package x profile) cells and blocks stray weight files.",
            "falsifier": "Any false admit, false reject, or undetected stray weight file.",
            "disposition": "supported_within_declared_manifest_scope" if h2_supported else "falsified",
            "evidence": {
                "p3CellsEvaluated": p3["cellsEvaluated"],
                "p3Accuracy": p3["accuracy"],
                "p3AccuracyWilson95Lcb": p3["accuracyWilson95Lcb"],
                "p3FalseAdmits": p3["falseAdmits"],
                "p3FalseRejects": p3["falseRejects"],
                "liveCleanClosurePassed": live_closure["passed"],
                "liveStrayWeightTamperBlocked": not tamper_closure_check["passed"],
            },
        },
        {
            "id": "H0_NULL_UNDECLARED_UPSTREAM_LEGAL_AMBIGUITY",
            "statement": "Mechanical license gates cannot independently adjudicate undisclosed upstream training-data rights or novel free-text legal addenda; unrecognized restriction clauses must fail closed (`ERR-LIC-AMBIGUOUS-RESTRICTION`) to human legal review.",
            "falsifier": "None (constitutional legal boundary).",
            "disposition": "confirmed_fail_closed_legal_boundary" if h0_confirmed else "not_triggered",
            "evidence": {
                "ambiguousPackageId": ambig_pkg["modelId"],
                "p3AdmittedAmbiguous": ambig_admit,
                "p3RefusalReasons": ambig_reasons,
            },
        },
    ]

    findings = list(file_findings)
    if not h1_falsified:
        findings.append("expected H1 SPDX-only falsification did not trigger")
    if not h2_supported:
        findings.append("expected H2 mechanical lattice + closure gate failed")
    if not h0_confirmed:
        findings.append("expected H0 ambiguous legal clause refusal did not trigger")

    verdict = "pass" if not findings else "fail"
    terminal_state = "completed_proposal_only" if verdict == "pass" else "experiment_contract_failure"

    preregistration = {
        "schema": PREREG_SCHEMA,
        "openQuestionId": "OPEN-015",
        "beadId": "fss-x4a.4.15",
        "question": "How can model-license restrictions be enforced mechanically in profiles and releases?",
        "authority": authority,
        "experimentGeneration": generation,
        "corpusSeed": CORPUS_SEED,
        "packageCount": len(corpus),
        "profileCount": len(PROFILES),
        "totalEvaluationCells": len(corpus) * len(PROFILES),
        "pinnedInputs": pinned_files,
        "sharedFailureDomains": [
            "upstream_model_card_omitting_distillation_teacher_license_taint",
            "release_packaging_script_copying_wildcard_weight_files_outside_manifest",
            "custom_freeform_addendum_attached_to_nominal_apache_or_mit_spdx",
        ],
        "privacyAndLicenseReview": {
            "bundlesAnyThirdPartyWeights": False,
            "privacyExposureAxis": 0.0,
            "reviewOutcome": "compliant_synthetic_manifest_policy_benchmark",
        },
        "stopRule": "Halt after evaluating all 96 (package x profile) cells across 3 policy engines plus clean and tampered live packaging-exclusion closure trials; reopen when `fss.model_package_manifest.v1` or `local_qualification.toml` release sibling rules change.",
    }

    matrix_doc = {
        "schema": MATRIX_SCHEMA,
        "openQuestionId": "OPEN-015",
        "engines": [p1, p2, p3],
        "livePackagingClosureClean": live_closure,
        "livePackagingClosureTamperProbe": tamper_closure_check,
    }

    hypothesis_doc = {
        "schema": HYPOTHESIS_SCHEMA,
        "openQuestionId": "OPEN-015",
        "hypotheses": hypotheses,
        "residualUnknowns": [
            "Jurisdiction-specific surveillance/biometric statutes require operator legal policy bindings outside SPDX/model-card licenses.",
            "Upstream training-dataset provenance audits require signed upstream attestations before ingestion into `fss.model_package_manifest.v1`.",
        ],
    }

    adr_proposal = {
        "schema": PROPOSAL_SCHEMA,
        "openQuestionId": "OPEN-015",
        "beadId": "fss-x4a.4.15",
        "disposition": "proposed_for_review_only",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "proposedArchitectureDirection": {
            "recommendedGate": "Enforce P3 deny-by-default restriction lattice + verified textDigest + transitive upstreamTaintRestrictions + 1:1 release-archive packaging-exclusion closure inside DSR (`scripts/sbom_crosscheck.py` & `local_qualification.toml` `license_inventory` sibling).",
            "reversibility": "Fully reversible release-gate policy configuration; fails closed on unrecognized restriction tokens.",
            "expiryTriggers": [
                "Schema upgrade to `fss.model_package_manifest.v2`",
                "Addition of a new release deployment profile or SPDX license family",
            ],
        },
    }

    emit(
        "license_policy_benchmark_complete",
        verdict,
        {
            "p1ProductionFalseAdmits": p1["productionFalseAdmits"],
            "p2ProductionFalseAdmits": p2["productionFalseAdmits"],
            "p3FalseAdmits": p3["falseAdmits"],
            "p3FalseRejects": p3["falseRejects"],
        },
    )

    report = {
        "schema": SCHEMA,
        "openQuestionId": "OPEN-015",
        "beadId": "fss-x4a.4.15",
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": None if verdict == "pass" else "ERR-OPEN-015-CONTRACT-FAILURE-001",
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "filesAudited": len(pinned_files),
        "findingCount": len(findings),
        "findings": findings,
        "p1ProductionFalseAdmits": p1["productionFalseAdmits"],
        "p2ProductionFalseAdmits": p2["productionFalseAdmits"],
        "p3FalseAdmits": p3["falseAdmits"],
        "p3FalseRejects": p3["falseRejects"],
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
        "# OPEN-015 Bounded Research Experiment Summary",
        "",
        f"- **Question**: `{prereg['question']}` (`fss-x4a.4.15`)",
        f"- **Verdict**: `{report['verdict']}` (`{report['terminalState']}`)",
        "- **Production Authority Granted**: `false` (proposal-only: `proposed_for_review_only`)",
        f"- **Evaluation Matrix**: `{prereg['packageCount']}` model packages x `{prereg['profileCount']}` profiles = `{prereg['totalEvaluationCells']}` cells",
        "",
        "## License Enforcement Gate Comparison",
        "",
        "| Policy Gate | Accuracy (95% LCB) | Total False Admits | Prod False Admits | False Rejects |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for e in matrix_doc["engines"]:
        lines.append(
            f"| `{e['engine']}` | {e['accuracy']:.4f} ({e['accuracyWilson95Lcb']:.4f}) | "
            f"{e['falseAdmits']} | {e['productionFalseAdmits']} | {e['falseRejects']} |"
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
    summary_md = render_summary_md(preregistration, matrix_doc, hypothesis_doc, report)
    events_jsonl = "\n".join(canonical_json(ev) for ev in events) + "\n"
    artifacts: list[tuple[str, bytes]] = [
        ("preregistration.json", (json.dumps(preregistration, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("license_policy_matrix.json", (json.dumps(matrix_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("hypothesis_evaluation.json", (json.dumps(hypothesis_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("adr_learning_proposal.json", (json.dumps(adr_proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")),
        ("events.jsonl", events_jsonl.encode("utf-8")),
        ("summary.md", summary_md.encode("utf-8")),
    ]
    files_manifest: list[dict[str, Any]] = []
    for name, payload in artifacts:
        qualification_receipt.atomic_write_bytes(bundle_dir / name, payload)
        files_manifest.append({"path": name, "bytes": len(payload), "sha256": sha256_bytes(payload)})

    manifest_body = {
        "schema": BUNDLE_SCHEMA,
        "openQuestionId": "OPEN-015",
        "beadId": "fss-x4a.4.15",
        "verdict": report["verdict"],
        "terminalState": report["terminalState"],
        "grantsProductionAuthority": False,
        "authorizesDeploymentPromotion": False,
        "rootLastPublicationOrder": [name for name, _ in artifacts] + ["manifest.json"],
        "files": files_manifest,
        "reportDigest": report["reportDigest"],
    }
    manifest_body["manifestDigest"] = canonical_digest(BUNDLE_SCHEMA, manifest_body)
    manifest_bytes = (json.dumps(manifest_body, indent=2, sort_keys=True) + "\n").encode("utf-8")
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", manifest_bytes)


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return False, {"schema": BUNDLE_SCHEMA, "verified": False, "verdict": "fail", "errors": ["missing manifest.json"]}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"schema": BUNDLE_SCHEMA, "verified": False, "verdict": "fail", "errors": [f"invalid manifest json: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected schema: {manifest.get('schema')}")
    if manifest.get("grantsProductionAuthority") is not False:
        errors.append("grantsProductionAuthority must be false")
    if manifest.get("authorizesDeploymentPromotion") is not False:
        errors.append("authorizesDeploymentPromotion must be false")

    recorded_digest = manifest.get("manifestDigest")
    expected_digest = canonical_digest(BUNDLE_SCHEMA, {k: v for k, v in manifest.items() if k != "manifestDigest"})
    if recorded_digest != expected_digest:
        errors.append(f"manifestDigest mismatch: expected {expected_digest}, got {recorded_digest}")

    files = manifest.get("files", [])
    if len(files) != 6:
        errors.append(f"expected 6 child files, got {len(files)}")
    for entry in files:
        rel = entry.get("path", "")
        fp = bundle_dir / rel
        if not fp.is_file():
            errors.append(f"missing child file: {rel}")
            continue
        raw = fp.read_bytes()
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}")
        if sha256_bytes(raw) != entry.get("sha256"):
            errors.append(f"sha256 mismatch for {rel}")

    ok = len(errors) == 0 and manifest.get("verdict") == "pass"
    return ok, {
        "schema": BUNDLE_SCHEMA,
        "verified": ok,
        "verdict": "pass" if ok else "fail",
        "manifestDigest": recorded_digest,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OPEN-015 mechanical model-license restriction policy experiment")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Execute preregistered OPEN-015 model-license policy experiment")
    p_run.add_argument("--authority", required=True, help="Explicit non-empty experiment authority identifier")
    p_run.add_argument("--generation", default=EXPERIMENT_GENERATION, help="Pinned non-latest experiment generation")
    p_run.add_argument("--bundle-dir", default="", help="Optional output directory for root-last 7-file proof bundle")
    p_run.add_argument("--surface", default="cli", help="Invocation surface identifier")
    p_run.add_argument(
        "--inject-stray-restricted-weight",
        action="store_true",
        help="Negative control: plant an unlisted restricted weight file in staged release to prove fail-closed closure",
    )

    p_verify = sub.add_parser("verify-bundle", help="Verify published OPEN-015 proof bundle offline")
    p_verify.add_argument("bundle_dir", help="Path to published OPEN-015 bundle directory")

    args = parser.parse_args(argv)
    if args.cmd == "verify-bundle":
        ok, doc = verify_bundle(Path(args.bundle_dir))
        print(json.dumps(doc, indent=2, sort_keys=True))
        return 0 if ok else 1

    bdir = Path(args.bundle_dir) if args.bundle_dir else None
    code, report = run_experiment(
        repo_root=REPO_ROOT,
        authority=args.authority,
        generation=args.generation,
        inject_stray_restricted_weight=args.inject_stray_restricted_weight,
        bundle_dir=bdir,
        surface=args.surface,
    )
    print(canonical_json(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
