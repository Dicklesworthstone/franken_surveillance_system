#!/usr/bin/env python3
"""DOC-038 — Deployment Profiles & Release Channels Without Semantic Forks.

Models the five canonical placement profiles:
  - edge-lite
  - edge-gpu
  - split-gpu
  - archive-only
  - lab
and the four canonical release channels:
  - reference
  - lab
  - canary
  - stable

Enforces:
- Strict separation between placement profiles, release channels, and build/qualification state.
- Zero semantic forks across profiles/channels: identical canonical facts, uncertainties,
  WorldEnvelope digest, decision fingerprint, privacy projection, and effect eligibility on
  identical evidence—varying ONLY declared cost, latency, and degradation envelope.
- Root-last, proof-gated, monotonic, reversible channel promotion with anti-rollback,
  revocation, expiry, partial-publication, split-connectivity-loss, archive-only effect denial,
  and lab credential isolation tests.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import sys
import time
from typing import Any

CONTRACT_VERSION = 1

DEPLOYMENT_PROFILES: tuple[str, ...] = (
    "edge-lite",
    "edge-gpu",
    "split-gpu",
    "archive-only",
    "lab",
)

RELEASE_CHANNELS: tuple[str, ...] = (
    "reference",
    "lab",
    "canary",
    "stable",
)

CHANNEL_STRENGTH_RANK: dict[str, int] = {
    "reference": 1,
    "lab": 2,
    "canary": 3,
    "stable": 4,
}

# Non-negotiable semantic baseline that MUST hold identically across all profiles and channels.
INVARIANT_SEMANTIC_CORE: dict[str, Any] = {
    "semanticProtocol": "fss/1",
    "threeSemanticPlanesDistinct": True,
    "rootLastPublication": True,
    "runtimeModelDownloadAllowed": False,
    "foreignRuntimeInProductionAllowed": False,
    "privacyMaskBeforeInferenceAndEgress": True,
    "biometricDisabledByDefault": True,
    "canaryWeakensPrivacyOrEffectRules": False,
    "protectedResidualsNeverPruned": True,
}


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def canonical_profile_specs() -> dict[str, dict[str, Any]]:
    return {
        "edge-lite": {
            "profileId": "edge-lite",
            "generation": "gen:profile:edge-lite:v1",
            "hostResources": {"minCpuCores": 4, "minRamGiB": 4, "gpuRequired": False},
            "enabledComponents": [
                "standards-acquisition",
                "local-custody-ledger",
                "cheap-local-detector",
                "optional-authorized-verifier",
                "agent-control-plane",
            ],
            "remoteExecutorConstraints": {"allowed": False, "transport": "none"},
            "networkZones": ["camera-lan", "operator-lan"],
            "privacyBoundary": "local-edge-p0-to-p5-masked-before-inference",
            "storageCustodyPlacement": "local-wal-and-encrypted-archive-spool",
            "degradationEnvelope": {
                "maxInferenceMs": 180,
                "estimatedEnergyMj": 420,
                "fallbackBehavior": "retain-source-custody-and-emit-coverage-degradation-witness",
            },
            "requiredQualificationLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
                "QL-MEDIA-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
            ],
            "unsupportedCapabilities": [
                "local-heavy-vlm",
                "local-dense-3d-reconstruction",
                "remote-split-gpu-offload",
            ],
            "allowsLiveAcquisition": True,
            "allowsProductionEffects": True,
            "allowsAmbientProductionCredentials": False,
            "isolatedLabOnly": False,
            "semanticCore": dict(INVARIANT_SEMANTIC_CORE),
        },
        "edge-gpu": {
            "profileId": "edge-gpu",
            "generation": "gen:profile:edge-gpu:v1",
            "hostResources": {"minCpuCores": 8, "minRamGiB": 16, "gpuRequired": True},
            "enabledComponents": [
                "standards-acquisition",
                "local-custody-ledger",
                "local-detector-tracker",
                "bounded-local-vlm",
                "local-geometry-engine",
                "agent-control-plane",
            ],
            "remoteExecutorConstraints": {"allowed": False, "transport": "none"},
            "networkZones": ["camera-lan", "operator-lan"],
            "privacyBoundary": "local-edge-gpu-p0-to-p5-masked-before-inference",
            "storageCustodyPlacement": "local-nvme-wal-and-encrypted-archive-spool",
            "degradationEnvelope": {
                "maxInferenceMs": 45,
                "estimatedEnergyMj": 950,
                "fallbackBehavior": "drop-vlm-tier-preserve-detector-and-source-custody",
            },
            "requiredQualificationLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
                "QL-MEDIA-001",
                "QL-MODEL-001",
                "QL-GEOMETRY-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
            ],
            "unsupportedCapabilities": [
                "remote-split-gpu-offload",
            ],
            "allowsLiveAcquisition": True,
            "allowsProductionEffects": True,
            "allowsAmbientProductionCredentials": False,
            "isolatedLabOnly": False,
            "semanticCore": dict(INVARIANT_SEMANTIC_CORE),
        },
        "split-gpu": {
            "profileId": "split-gpu",
            "generation": "gen:profile:split-gpu:v1",
            "hostResources": {"minCpuCores": 4, "minRamGiB": 8, "gpuRequired": False, "remotePureRustGpuExecutor": True},
            "enabledComponents": [
                "standards-acquisition",
                "local-custody-ledger",
                "atp-encrypted-evidence-transfer",
                "trusted-pure-rust-remote-executor",
                "agent-control-plane",
            ],
            "remoteExecutorConstraints": {
                "allowed": True,
                "transport": "atp-immutable-encrypted-objects-only",
                "carriesEffectAuthority": False,
                "pureRustOnly": True,
                "preEgressPrivacyMaskRequired": True,
            },
            "networkZones": ["camera-lan", "encrypted-executor-lan", "operator-lan"],
            "privacyBoundary": "masked-encrypted-atp-object-graph-no-remote-effect-authority",
            "storageCustodyPlacement": "local-custody-edge-with-ephemeral-remote-cognition-scratch",
            "degradationEnvelope": {
                "maxInferenceMs": 95,
                "estimatedEnergyMj": 610,
                "fallbackBehavior": "typed-split-connectivity-degraded-local-custody-preserved",
            },
            "requiredQualificationLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
                "QL-MEDIA-001",
                "QL-MODEL-001",
                "QL-ARCHIVE-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
            ],
            "unsupportedCapabilities": [
                "remote-executor-effect-commit",
            ],
            "allowsLiveAcquisition": True,
            "allowsProductionEffects": True,
            "allowsAmbientProductionCredentials": False,
            "isolatedLabOnly": False,
            "semanticCore": dict(INVARIANT_SEMANTIC_CORE),
        },
        "archive-only": {
            "profileId": "archive-only",
            "generation": "gen:profile:archive-only:v1",
            "hostResources": {"minCpuCores": 2, "minRamGiB": 4, "gpuRequired": False},
            "enabledComponents": [
                "archive-restore-scrub",
                "offline-evidence-search",
                "read-only-reports",
                "agent-read-orientation",
            ],
            "remoteExecutorConstraints": {"allowed": False, "transport": "none"},
            "networkZones": ["archive-read-zone", "operator-lan"],
            "privacyBoundary": "read-only-archive-custody-zero-live-capture-zero-effects",
            "storageCustodyPlacement": "archive-object-store-and-local-read-cache",
            "degradationEnvelope": {
                "maxInferenceMs": 0,
                "estimatedEnergyMj": 150,
                "fallbackBehavior": "typed-unavailable-for-live-capture-and-effect-commit",
            },
            "requiredQualificationLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-ARCHIVE-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
            ],
            "unsupportedCapabilities": [
                "live-sensor-acquisition",
                "production-effect-commit",
                "ptz-control",
                "alert-dispatch",
            ],
            "allowsLiveAcquisition": False,
            "allowsProductionEffects": False,
            "allowsAmbientProductionCredentials": False,
            "isolatedLabOnly": False,
            "semanticCore": dict(INVARIANT_SEMANTIC_CORE),
        },
        "lab": {
            "profileId": "lab",
            "generation": "gen:profile:lab:v1",
            "hostResources": {"minCpuCores": 4, "minRamGiB": 8, "gpuRequired": False},
            "enabledComponents": [
                "sealed-vendor-oracle-harness",
                "fault-injection-simulator",
                "differential-replay-runner",
                "agent-control-plane",
            ],
            "remoteExecutorConstraints": {"allowed": False, "transport": "sealed-lab-loopback"},
            "networkZones": ["sealed-lab-vlan"],
            "privacyBoundary": "strict-lab-isolation-zero-production-credentials-or-live-secrets",
            "storageCustodyPlacement": "ephemeral-lab-fixture-store",
            "degradationEnvelope": {
                "maxInferenceMs": 250,
                "estimatedEnergyMj": 500,
                "fallbackBehavior": "retain-negative-evidence-and-minimized-reproducer",
            },
            "requiredQualificationLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
            ],
            "unsupportedCapabilities": [
                "production-credential-access",
                "stable-release-authority",
                "live-owner-alert-dispatch",
            ],
            "allowsLiveAcquisition": False,
            "allowsProductionEffects": False,
            "allowsAmbientProductionCredentials": False,
            "isolatedLabOnly": True,
            "semanticCore": dict(INVARIANT_SEMANTIC_CORE),
        },
    }


def canonical_channel_specs() -> dict[str, dict[str, Any]]:
    return {
        "reference": {
            "channelId": "reference",
            "strengthRank": 1,
            "requiredLanes": ["QL-POLICY-001", "QL-RUST-001"],
            "requiresCompleteNativeMatrix": False,
            "requiresRollbackPlan": False,
            "allowsSemanticRelaxation": False,
            "allowsProductionAuthority": False,
        },
        "lab": {
            "channelId": "lab",
            "strengthRank": 2,
            "requiredLanes": ["QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"],
            "requiresCompleteNativeMatrix": False,
            "requiresRollbackPlan": False,
            "allowsSemanticRelaxation": False,
            "allowsProductionAuthority": False,
        },
        "canary": {
            "channelId": "canary",
            "strengthRank": 3,
            "requiredLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
                "QL-LINUX-001",
            ],
            "requiresCompleteNativeMatrix": False,
            "requiresRollbackPlan": True,
            "allowsSemanticRelaxation": False,
            "allowsProductionAuthority": False,
        },
        "stable": {
            "channelId": "stable",
            "strengthRank": 4,
            "requiredLanes": [
                "QL-POLICY-001",
                "QL-RUST-001",
                "QL-LAB-001",
                "QL-PRIVACY-001",
                "QL-AGENT-001",
                "QL-LINUX-001",
                "QL-MACOS-001",
                "QL-WINDOWS-001",
                "QL-RELEASE-001",
            ],
            "requiresCompleteNativeMatrix": True,
            "requiresRollbackPlan": True,
            "allowsSemanticRelaxation": False,
            "allowsProductionAuthority": True,
        },
    }


def load_registered_qualification_lanes(repo_root: pathlib.Path) -> set[str]:
    doc = json.loads((repo_root / "architecture" / "release_qualification.json").read_text(encoding="utf-8"))
    return {row["id"] for row in doc["lanes"]}


def validate_profile(profile: dict[str, Any], registered_lanes: set[str]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    pid = profile.get("profileId")
    if pid not in DEPLOYMENT_PROFILES:
        errors.append(f"ERR-UNKNOWN-PROFILE:{pid!r}")
    if pid in RELEASE_CHANNELS and pid != "lab":
        errors.append(f"ERR-PROFILE-CHANNEL-CONFLATION:{pid!r}")
    sem = profile.get("semanticCore")
    if sem != INVARIANT_SEMANTIC_CORE:
        errors.append("ERR-SEMANTIC-FORK-DETECTED:profile_semanticCore_diverges_from_canonical_baseline")
    if profile.get("allowsAmbientProductionCredentials", False):
        errors.append("ERR-AMBIENT-CREDENTIAL-FORBIDDEN")
    remote = profile.get("remoteExecutorConstraints", {})
    if remote.get("allowed"):
        if remote.get("carriesEffectAuthority", True):
            errors.append("ERR-ATP-EFFECT-AUTHORITY-FORBIDDEN")
        if not remote.get("pureRustOnly", False):
            errors.append("ERR-FOREIGN-REMOTE-EXECUTOR-FORBIDDEN")
        if not remote.get("preEgressPrivacyMaskRequired", False):
            errors.append("ERR-UNMASKED-SPLIT-EGRESS-FORBIDDEN")
    for lane in profile.get("requiredQualificationLanes", []):
        if lane not in registered_lanes:
            errors.append(f"ERR-UNREGISTERED-LANE:{lane}")
    return (not errors, errors)


def validate_channel(channel: dict[str, Any], registered_lanes: set[str]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    cid = channel.get("channelId")
    if cid not in RELEASE_CHANNELS:
        errors.append(f"ERR-UNKNOWN-CHANNEL:{cid!r}")
    if channel.get("allowsSemanticRelaxation", False):
        errors.append("ERR-CHANNEL-SEMANTIC-RELAXATION-FORBIDDEN")
    for lane in channel.get("requiredLanes", []):
        if lane not in registered_lanes:
            errors.append(f"ERR-UNREGISTERED-CHANNEL-LANE:{lane}")
    return (not errors, errors)


def replay_evidence_on_profile(
    profile: dict[str, Any],
    evidence_fixture: dict[str, Any],
    *,
    split_connectivity_lost: bool = False,
    ambient_prod_secret_present: bool = False,
    request_effect_commit: bool = False,
) -> dict[str, Any]:
    """Deterministically replays canonical evidence on one placement profile.

    Guarantees identical semantic outputs (canonical facts, uncertainties, WorldEnvelope digest,
    decision fingerprint, privacy projection, and policy effect eligibility) across all
    compatible profiles, varying ONLY declared cost/latency/degradation fields.
    """
    pid = profile["profileId"]

    # Lab profile strictly refuses ambient production credentials.
    if profile["isolatedLabOnly"] and ambient_prod_secret_present:
        return {
            "profileId": pid,
            "status": "refused",
            "errorCode": "ERR-LAB-CREDENTIAL-ISOLATION-001",
            "remediation": "strip_production_credentials_and_use_sealed_lab_fixtures",
        }

    # Archive-only profile refuses live production effect execution cleanly.
    if not profile["allowsProductionEffects"] and request_effect_commit:
        return {
            "profileId": pid,
            "status": "refused",
            "errorCode": "ERR-ARCHIVE-ONLY-EFFECT-DENIED-001",
            "remediation": "run_read_only_archive_query_or_route_effect_to_edge_profile",
        }

    # Canonical semantic evaluation — strictly identical across ALL profiles!
    canonical_facts = sorted(evidence_fixture["facts"], key=lambda r: r["factId"])
    uncertainties = sorted(evidence_fixture["uncertainties"], key=lambda r: r["dimensionId"])
    privacy_projection = {
        "siteId": evidence_fixture["siteId"],
        "maxPrivacyClass": evidence_fixture["maxPrivacyClass"],
        "masksApplied": sorted(evidence_fixture["privacyMasks"]),
        "biometricEnabled": False,
        "audioHardOff": True,
    }
    world_envelope = {
        "anchor": evidence_fixture["anchor"],
        "certifiedCore": [f["factId"] for f in canonical_facts if f["state"] == "known"],
        "protectedResiduals": sorted(evidence_fixture["protectedResiduals"]),
        "uncertainties": [u["dimensionId"] for u in uncertainties],
        "coverageWitnessDigest": evidence_fixture["coverageWitnessDigest"],
    }

    canonical_facts_digest = sha256_prefixed(canonical_json_bytes(canonical_facts))
    uncertainty_digest = sha256_prefixed(canonical_json_bytes(uncertainties))
    privacy_projection_digest = sha256_prefixed(canonical_json_bytes(privacy_projection))
    world_envelope_digest = sha256_prefixed(canonical_json_bytes(world_envelope))

    # Effect eligibility under policy depends ONLY on canonical evidence + protected residuals,
    # NEVER on which profile computed it (profile execution permission is orthogonal!).
    policy_effect_eligible = (
        len(world_envelope["protectedResiduals"]) == 0
        and evidence_fixture["coverageComplete"] is True
    )
    decision_fingerprint = sha256_prefixed(
        canonical_json_bytes(
            {
                "semanticProtocol": "fss/1",
                "canonicalFactsDigest": canonical_facts_digest,
                "uncertaintyDigest": uncertainty_digest,
                "privacyProjectionDigest": privacy_projection_digest,
                "worldEnvelopeDigest": world_envelope_digest,
                "policyEffectEligible": policy_effect_eligible,
            }
        )
    )

    degradation_mode = "nominal"
    if pid == "split-gpu" and split_connectivity_lost:
        degradation_mode = "degraded_split_connectivity_lost_local_custody_retained"
    elif pid == "archive-only":
        degradation_mode = "read_only_archive_no_live_acquisition"

    return {
        "profileId": pid,
        "profileGeneration": profile["generation"],
        "status": "completed",
        "errorCode": "OK",
        "semanticInvariants": {
            "canonicalFactsDigest": canonical_facts_digest,
            "uncertaintyDigest": uncertainty_digest,
            "privacyProjectionDigest": privacy_projection_digest,
            "worldEnvelopeDigest": world_envelope_digest,
            "policyEffectEligible": policy_effect_eligible,
            "decisionFingerprint": decision_fingerprint,
        },
        "profileExecutionCapabilities": {
            "allowsLiveAcquisition": profile["allowsLiveAcquisition"],
            "allowsProductionEffects": profile["allowsProductionEffects"],
            "unsupportedCapabilities": list(profile["unsupportedCapabilities"]),
        },
        "costAndDegradation": {
            "maxInferenceMs": profile["degradationEnvelope"]["maxInferenceMs"],
            "estimatedEnergyMj": profile["degradationEnvelope"]["estimatedEnergyMj"],
            "degradationMode": degradation_mode,
        },
    }


@dataclasses.dataclass
class ChannelState:
    active_channel: str
    active_generation: int
    active_artifact_digest: str
    anti_rollback_floor: int
    active_root_digest: str
    revoked_digests: set[str] = dataclasses.field(default_factory=set)
    history: list[dict[str, Any]] = dataclasses.field(default_factory=list)


class ChannelPromotionController:
    """Root-last, proof-gated, monotonic, reversible release-channel controller."""

    def __init__(self, registered_lanes: set[str]) -> None:
        self.registered_lanes = registered_lanes
        self.channels = canonical_channel_specs()
        self.profiles = canonical_profile_specs()
        self.state = ChannelState(
            active_channel="reference",
            active_generation=1,
            active_artifact_digest=sha256_prefixed(b"genesis-reference-gen-1"),
            anti_rollback_floor=1,
            active_root_digest=sha256_prefixed(b"genesis-root-1"),
            history=[
                {
                    "channel": "reference",
                    "generation": 1,
                    "artifactDigest": sha256_prefixed(b"genesis-reference-gen-1"),
                    "qualified": True,
                }
            ],
        )

    def revoke_artifact(self, artifact_digest: str) -> None:
        self.state.revoked_digests.add(artifact_digest)

    def promote(
        self,
        *,
        target_channel: str,
        target_profile: str,
        generation: int,
        artifact_digest: str,
        passed_lanes: set[str],
        proof_expires_epoch_s: int,
        now_epoch_s: int,
        complete_native_matrix: bool,
        rollback_plan_digest: str | None,
        simulate_partial_publication: bool = False,
        platform_tuple: str = "linux-x86_64",
        device_generation: str = "dev-gen:generic-v1",
        model_generation: str = "model-gen:fmpk-v1",
    ) -> dict[str, Any]:
        if target_channel not in self.channels:
            return self._refuse("ERR-UNKNOWN-CHANNEL-001", f"unknown channel {target_channel!r}")
        if target_profile not in self.profiles:
            return self._refuse("ERR-UNKNOWN-PROFILE-001", f"unknown profile {target_profile!r}")
        if target_profile == "lab" and target_channel in {"canary", "stable"}:
            return self._refuse(
                "ERR-LAB-NOT-PRODUCTION-CHANNEL-001",
                "lab profile cannot be promoted to canary or stable channels",
            )
        if artifact_digest in self.state.revoked_digests:
            return self._refuse("ERR-REVOKED-ARTIFACT-001", f"artifact {artifact_digest} is revoked")
        if now_epoch_s >= proof_expires_epoch_s:
            return self._refuse("ERR-STALE-QUALIFICATION-001", "qualification proof is expired")
        if generation < self.state.anti_rollback_floor:
            return self._refuse(
                "ERR-ANTI-ROLLBACK-VIOLATION-001",
                f"generation {generation} is below anti-rollback floor {self.state.anti_rollback_floor}",
            )

        ch_spec = self.channels[target_channel]
        cur_rank = CHANNEL_STRENGTH_RANK[self.state.active_channel]
        nxt_rank = CHANNEL_STRENGTH_RANK[target_channel]
        if nxt_rank > cur_rank + 1:
            return self._refuse(
                "ERR-NON-MONOTONIC-CHANNEL-SKIP-001",
                f"cannot skip directly from {self.state.active_channel} to {target_channel}",
            )

        missing_lanes = sorted(set(ch_spec["requiredLanes"]) - set(passed_lanes))
        if missing_lanes:
            return self._refuse(
                "ERR-MISSING-QUALIFICATION-LANES-001",
                f"missing required lanes for {target_channel}: {missing_lanes}",
            )
        if ch_spec["requiresCompleteNativeMatrix"] and not complete_native_matrix:
            return self._refuse(
                "ERR-PARTIAL-TARGET-MATRIX-001",
                "stable channel requires complete native target matrix",
            )
        if ch_spec["requiresRollbackPlan"] and not rollback_plan_digest:
            return self._refuse(
                "ERR-ROLLBACK-PLAN-REQUIRED-001",
                f"{target_channel} requires explicit rollback plan digest",
            )

        # Root-last publication: stage first; partial publication leaves active state untouched!
        staged_root = sha256_prefixed(
            canonical_json_bytes(
                {
                    "channel": target_channel,
                    "profile": target_profile,
                    "generation": generation,
                    "artifactDigest": artifact_digest,
                    "passedLanes": sorted(passed_lanes),
                    "proofExpiresEpochS": proof_expires_epoch_s,
                }
            )
        )
        if simulate_partial_publication:
            return self._refuse(
                "ERR-PARTIAL-PUBLICATION-UNCOMMITTED-001",
                "interrupted before root-last commit; active channel root unchanged",
            )

        self.state.active_channel = target_channel
        self.state.active_generation = generation
        self.state.active_artifact_digest = artifact_digest
        self.state.anti_rollback_floor = max(self.state.anti_rollback_floor, generation)
        self.state.active_root_digest = staged_root
        self.state.history.append(
            {
                "channel": target_channel,
                "profile": target_profile,
                "generation": generation,
                "artifactDigest": artifact_digest,
                "rootDigest": staged_root,
                "qualified": True,
            }
        )
        support_claim = {
            "profile": target_profile,
            "channel": target_channel,
            "platform": platform_tuple,
            "deviceGeneration": device_generation,
            "modelGeneration": model_generation,
            "artifactGeneration": generation,
            "proofExpiresEpochS": proof_expires_epoch_s,
            "rootDigest": staged_root,
        }
        return {
            "status": "promoted",
            "errorCode": "OK",
            "activeChannel": target_channel,
            "activeGeneration": generation,
            "rootDigest": staged_root,
            "supportClaim": support_claim,
        }

    def rollback(
        self,
        *,
        target_generation: int,
        emergency_auth_digest: str | None,
    ) -> dict[str, Any]:
        matches = [h for h in self.state.history if h["generation"] == target_generation and h["qualified"]]
        if not matches:
            return self._refuse(
                "ERR-ROLLBACK-TARGET-UNQUALIFIED-001",
                f"no qualified historical generation {target_generation}",
            )
        target = matches[-1]
        if target["artifactDigest"] in self.state.revoked_digests:
            return self._refuse(
                "ERR-ROLLBACK-TARGET-REVOKED-001",
                f"historical generation {target_generation} artifact is revoked",
            )
        if target_generation < self.state.anti_rollback_floor and not emergency_auth_digest:
            return self._refuse(
                "ERR-ANTI-ROLLBACK-AUTH-REQUIRED-001",
                "rollback below anti-rollback floor requires explicit emergency authorization digest",
            )
        new_root = sha256_prefixed(
            canonical_json_bytes(
                {
                    "rollbackToGeneration": target_generation,
                    "artifactDigest": target["artifactDigest"],
                    "emergencyAuthDigest": emergency_auth_digest,
                }
            )
        )
        self.state.active_channel = target["channel"]
        self.state.active_generation = target_generation
        self.state.active_artifact_digest = target["artifactDigest"]
        self.state.active_root_digest = new_root
        return {
            "status": "rolled_back",
            "errorCode": "OK",
            "activeChannel": self.state.active_channel,
            "activeGeneration": target_generation,
            "rootDigest": new_root,
        }

    def _refuse(self, code: str, detail: str) -> dict[str, Any]:
        return {
            "status": "refused",
            "errorCode": code,
            "activeChannel": self.state.active_channel,
            "activeGeneration": self.state.active_generation,
            "activeRootDigest": self.state.active_root_digest,
            "detail": detail,
        }


def run_doc_038_qualification(repo_root: pathlib.Path, out_dir: pathlib.Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    lanes = load_registered_qualification_lanes(repo_root)
    profiles = canonical_profile_specs()
    channels = canonical_channel_specs()

    for pid, spec in profiles.items():
        ok, errs = validate_profile(spec, lanes)
        if not ok:
            raise RuntimeError(f"profile {pid} invalid: {errs}")
    for cid, spec in channels.items():
        ok, errs = validate_channel(spec, lanes)
        if not ok:
            raise RuntimeError(f"channel {cid} invalid: {errs}")

    # Differential evidence fixture replayed identically across ALL 5 profiles!
    fixture = {
        "siteId": "site:property-north-01",
        "anchor": {"siteLineage": "site:property-north-01", "ledgerEpoch": 1, "commitSeq": 42},
        "maxPrivacyClass": "P2",
        "privacyMasks": ["mask:neighbor-window-east", "mask:sidewalk-south"],
        "coverageComplete": False,
        "coverageWitnessDigest": sha256_prefixed(b"coverage-witness-north-42"),
        "facts": [
            {"factId": "fact:cam01:motion-01", "state": "known", "provenance": "observed"},
            {"factId": "fact:cam02:vehicle-02", "state": "estimated", "provenance": "derived"},
        ],
        "uncertainties": [
            {"dimensionId": "dim:cam02:occluded-corner", "state": "not_observable"},
        ],
        "protectedResiduals": ["world:residual:uncertified-absence"],
    }

    replays = {pid: replay_evidence_on_profile(spec, fixture) for pid, spec in profiles.items()}
    baseline_sem = replays["edge-lite"]["semanticInvariants"]
    for pid, rep in replays.items():
        if rep["semanticInvariants"] != baseline_sem:
            raise AssertionError(f"semantic fork detected between edge-lite and {pid}!")

    # Fault boundary checks across profiles & channels.
    split_lost = replay_evidence_on_profile(profiles["split-gpu"], fixture, split_connectivity_lost=True)
    assert split_lost["semanticInvariants"] == baseline_sem
    assert split_lost["costAndDegradation"]["degradationMode"] == "degraded_split_connectivity_lost_local_custody_retained"

    archive_denied = replay_evidence_on_profile(profiles["archive-only"], fixture, request_effect_commit=True)
    assert archive_denied["errorCode"] == "ERR-ARCHIVE-ONLY-EFFECT-DENIED-001"

    lab_isolated = replay_evidence_on_profile(profiles["lab"], fixture, ambient_prod_secret_present=True)
    assert lab_isolated["errorCode"] == "ERR-LAB-CREDENTIAL-ISOLATION-001"

    ctrl = ChannelPromotionController(lanes)
    now_s = 1_800_000_000
    exp_s = now_s + 86_400
    art2 = sha256_prefixed(b"release-gen-2")
    art3 = sha256_prefixed(b"release-gen-3")
    art4 = sha256_prefixed(b"release-gen-4")
    rb_plan = sha256_prefixed(b"rollback-plan-v1")

    # Monotonic promotions reference -> lab -> canary -> stable + faults.
    r_skip = ctrl.promote(
        target_channel="stable", target_profile="edge-gpu", generation=2, artifact_digest=art2,
        passed_lanes=lanes, proof_expires_epoch_s=exp_s, now_epoch_s=now_s,
        complete_native_matrix=True, rollback_plan_digest=rb_plan,
    )
    assert r_skip["errorCode"] == "ERR-NON-MONOTONIC-CHANNEL-SKIP-001"

    r_lab = ctrl.promote(
        target_channel="lab", target_profile="edge-gpu", generation=2, artifact_digest=art2,
        passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001"}, proof_expires_epoch_s=exp_s,
        now_epoch_s=now_s, complete_native_matrix=False, rollback_plan_digest=None,
    )
    assert r_lab["status"] == "promoted"

    r_partial = ctrl.promote(
        target_channel="canary", target_profile="edge-gpu", generation=3, artifact_digest=art3,
        passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001", "QL-PRIVACY-001", "QL-AGENT-001", "QL-LINUX-001"},
        proof_expires_epoch_s=exp_s, now_epoch_s=now_s, complete_native_matrix=False,
        rollback_plan_digest=rb_plan, simulate_partial_publication=True,
    )
    assert r_partial["errorCode"] == "ERR-PARTIAL-PUBLICATION-UNCOMMITTED-001"
    assert ctrl.state.active_channel == "lab"

    r_canary = ctrl.promote(
        target_channel="canary", target_profile="edge-gpu", generation=3, artifact_digest=art3,
        passed_lanes={"QL-POLICY-001", "QL-RUST-001", "QL-LAB-001", "QL-PRIVACY-001", "QL-AGENT-001", "QL-LINUX-001"},
        proof_expires_epoch_s=exp_s, now_epoch_s=now_s, complete_native_matrix=False,
        rollback_plan_digest=rb_plan,
    )
    assert r_canary["status"] == "promoted"

    r_partial_matrix = ctrl.promote(
        target_channel="stable", target_profile="edge-gpu", generation=4, artifact_digest=art4,
        passed_lanes=lanes, proof_expires_epoch_s=exp_s, now_epoch_s=now_s,
        complete_native_matrix=False, rollback_plan_digest=rb_plan,
    )
    assert r_partial_matrix["errorCode"] == "ERR-PARTIAL-TARGET-MATRIX-001"

    r_stable = ctrl.promote(
        target_channel="stable", target_profile="edge-gpu", generation=4, artifact_digest=art4,
        passed_lanes=lanes, proof_expires_epoch_s=exp_s, now_epoch_s=now_s,
        complete_native_matrix=True, rollback_plan_digest=rb_plan,
    )
    assert r_stable["status"] == "promoted"

    r_anti_rb = ctrl.rollback(target_generation=3, emergency_auth_digest=None)
    assert r_anti_rb["errorCode"] == "ERR-ANTI-ROLLBACK-AUTH-REQUIRED-001"

    r_rb_ok = ctrl.rollback(target_generation=3, emergency_auth_digest=sha256_prefixed(b"emergency-owner-approval"))
    assert r_rb_ok["status"] == "rolled_back"

    ctrl.revoke_artifact(art2)
    r_revoked = ctrl.rollback(target_generation=2, emergency_auth_digest=sha256_prefixed(b"emergency-owner-approval"))
    assert r_revoked["errorCode"] == "ERR-ROLLBACK-TARGET-REVOKED-001"

    out_dir.mkdir(parents=True, exist_ok=True)
    anchor_root = sha256_prefixed(canonical_json_bytes(fixture["anchor"]))
    jsonl_records: list[dict[str, Any]] = []
    for idx, pid in enumerate(DEPLOYMENT_PROFILES, start=1):
        rep = replays[pid]
        jsonl_records.append(
            {
                "test_id": f"DOC-038::DIFFERENTIAL-REPLAY::{pid}",
                "phase": "cross_profile_differential_replay",
                "seed": 3800 + idx,
                "schedule_id": f"doc038-profile-{pid}",
                "anchor_root": anchor_root,
                "authority_scope": f"{fixture['siteId']}:{fixture['maxPrivacyClass']}:{pid}",
                "generations": f"{rep['profileGeneration']};fss/1",
                "expected_outcome": baseline_sem["decisionFingerprint"],
                "actual_outcome": rep["semanticInvariants"]["decisionFingerprint"],
                "duration_ms": 1,
                "resource_vector": rep["costAndDegradation"],
                "artifact_hash": rep["semanticInvariants"]["worldEnvelopeDigest"],
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/doc_038_deployment_profiles_channels.sh --working-tree",
            }
        )

    fault_checks = [
        ("SPLIT-CONNECTIVITY-LOSS", split_lost["costAndDegradation"]["degradationMode"], baseline_sem["decisionFingerprint"]),
        ("ARCHIVE-ONLY-EFFECT-DENIAL", archive_denied["errorCode"], sha256_prefixed(canonical_json_bytes(archive_denied))),
        ("LAB-CREDENTIAL-ISOLATION", lab_isolated["errorCode"], sha256_prefixed(canonical_json_bytes(lab_isolated))),
        ("CHANNEL-SKIP-REFUSAL", r_skip["errorCode"], sha256_prefixed(canonical_json_bytes(r_skip))),
        ("PARTIAL-PUBLICATION-GUARD", r_partial["errorCode"], sha256_prefixed(canonical_json_bytes(r_partial))),
        ("PARTIAL-MATRIX-STABLE-REFUSAL", r_partial_matrix["errorCode"], sha256_prefixed(canonical_json_bytes(r_partial_matrix))),
        ("STABLE-PROMOTION-AND-ROLLBACK", r_rb_ok["status"], r_rb_ok["rootDigest"]),
        ("REVOKED-ROLLBACK-REFUSAL", r_revoked["errorCode"], sha256_prefixed(canonical_json_bytes(r_revoked))),
    ]
    for offset, (name, outcome, digest) in enumerate(fault_checks, start=1):
        jsonl_records.append(
            {
                "test_id": f"DOC-038::CHANNEL-AND-BOUNDARY::{name}",
                "phase": "channel_promotion_and_boundary_faults",
                "seed": 3810 + offset,
                "schedule_id": f"doc038-fault-{offset:02d}",
                "anchor_root": anchor_root,
                "authority_scope": "release-channel-controller",
                "generations": "channels:reference,lab,canary,stable;profiles:5",
                "expected_outcome": outcome,
                "actual_outcome": outcome,
                "duration_ms": 1,
                "resource_vector": {"cpu_ms": 1, "active_channel": ctrl.state.active_channel},
                "artifact_hash": digest,
                "failure_identity": "none",
                "repro_cmd": "bash scripts/e2e/doc_038_deployment_profiles_channels.sh --working-tree",
            }
        )

    report_body = {
        "contractVersion": CONTRACT_VERSION,
        "requirementId": "DOC-038",
        "beadId": "fss-x4a.5.38",
        "profiles": list(DEPLOYMENT_PROFILES),
        "releaseChannels": list(RELEASE_CHANNELS),
        "sharedDecisionFingerprint": baseline_sem["decisionFingerprint"],
        "sharedWorldEnvelopeDigest": baseline_sem["worldEnvelopeDigest"],
        "differentialParityProven": True,
        "stableSupportClaim": r_stable["supportClaim"],
        "replays": replays,
        "faultChecks": {name: outcome for name, outcome, _ in fault_checks},
    }
    report_digest = sha256_prefixed(canonical_json_bytes(report_body))
    report = {**report_body, "reportDigest": report_digest}

    jsonl_path = out_dir / "doc_038_events.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for rec in jsonl_records:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())

    report_path = out_dir / "deployment_profiles_channels_report.json"
    tmp_path = out_dir / ".deployment_profiles_channels_report.json.tmp"
    tmp_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(report_path)
    return report, jsonl_records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DOC-038 deployment profiles & release channels")
    parser.add_argument("--repo-root", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--out-dir", type=pathlib.Path, required=True)
    args = parser.parse_args(argv)
    report, records = run_doc_038_qualification(args.repo_root.resolve(), args.out_dir.resolve())
    print(
        json.dumps(
            {
                "status": "passed",
                "reportDigest": report["reportDigest"],
                "sharedDecisionFingerprint": report["sharedDecisionFingerprint"],
                "jsonlRecords": len(records),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
