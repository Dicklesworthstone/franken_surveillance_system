#!/usr/bin/env bash
# DOC-010 (fss-x4a.5.10): Audio opt-in and hard-off guarantees e2e.
# Runs the fss-core doc_010_audio_opt_in_and_hard_off suite:
# - Default-off hard-off policy proving ALL 6 separately scoped stages (Acquisition, Decode, Storage,
#   Inference, Export, RemoteTransfer) refuse audio even when camera advertises audio and caller
#   holds generic video capability, retaining zero audio bytes and zero derived features;
# - Zero-audio-artifact verifier catching leaked RIFF/WAVE, FLAC, Ogg/Opus, MP4 soun/mp4a, ADTS
#   AAC frames, and metadata audio-track/feature declarations on disabled paths;
# - Explicit opt-in preconditions (jurisdiction, non-lab consent digest, non-excluded zone,
#   PRIV-009 bystander & RISK-028 children/interior refusal, bounded retention, transcript/embedding
#   deletion closure, separate speech transcription & A/V sync model admission, section 12.8
#   audio-only person-ID prohibition, separate source vs derived identity, untrusted taint, and
#   microphone-fault video-coverage orthogonality);
# - Full fault & lifecycle matrix (revocation to hard-off, expired grants, FSS-121 pressure
#   shedding vs incident preservation, INV-032 lab-digest refusal, ContractBasis mismatch,
#   idempotency replay vs conflict, sequence/clock skew, stale generation, cooperative cancel+drain,
#   crash/restart canonical checkpoint round-trip & tamper/version refusal, quarantine/indeterminate,
#   and secret/raw-audio-free JSONL receipts).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_010_audio_opt_in_and_hard_off.sh"
e2e_init "doc_010_audio_opt_in_and_hard_off" "fss-x4a.5.10" "$@"
export FSS_EXPECTED_ROSTER="doc_010_default_hard_off_six_stage_isolation_and_zero_artifact_proof,doc_010_explicit_opt_in_privacy_zones_separate_identities_and_mic_fault_orthogonality,doc_010_faults_revocation_pressure_stale_idempotency_cancel_crash_restart_quarantine"
e2e_cargo_test "fss-core" "doc_010_audio_opt_in_and_hard_off"
e2e_summary
