#!/usr/bin/env bash
# DOC-054 (fss-x4a.5.54): Shared frame pyramids, cache-shaped tiling, packed layouts,
# and isolated optional accelerator host mediation behind scalar truth.
#
# Executes the fss-tensor doc_054_pyramid_tile_accel_contract suite proving:
# - Generation-leased immutable multiscale pyramid sharing with zero-copy strided ROI views,
#   full FSS-120 span/transform/redaction lineage, and exact direct-replay equivalence;
# - Strict privacy noninterference across policy/compartment/redaction boundaries, stale
#   generation eviction, and critical-pressure fail-closed cache refusal;
# - Deterministic cache-shaped tile planning from registered hardware facts, scratch OOM
#   guarding, packed F32/INT8 matmul and tiled bilinear resize differential parity vs scalar
#   reference oracles across edge pixels and uneven tails;
# - Isolated optional Apple Metal / NVIDIA CUDA host mediation over immutable ATP refs with
#   schema-aligned ModelExecutionReceipt (`fss.model_execution_receipt.v1`), full fault matrix
#   (OOM/hang/crash/unavailable/incompatible/thermal/cancel/drift/foreign-runtime), host
#   quarantine, inactive negative-evidence retention, and raw timing distributions.
#
# No-Claim: proves pure-Rust contracts, CPU scalar vs tiled/packed kernels, and simulated
# isolated Apple/NVIDIA host mediation in fss-tensor; does not execute physical Metal/CUDA
# hardware drivers or measure physical GPU energy rails.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_054_pyramid_tile_accel.sh"
e2e_init "doc_054_pyramid_tile_accel" "fss-x4a.5.54" "$@"
export FSS_EXPECTED_ROSTER="pyramid_sharing_equivalence_views_strides_lineage_and_amortization,pyramid_privacy_noninterference_and_generation_fencing,cache_shaped_tiling_packed_layouts_and_scalar_differential_gate,isolated_apple_and_nvidia_hosts_admit_within_tolerance_with_schema_receipts,accelerator_fault_matrix_quarantine_authority_and_cancellation_drain,live_raw_distribution_scalar_vs_tiled_and_shared_pyramid_benchmark"
e2e_cargo_test "fss-tensor" "doc_054_pyramid_tile_accel_contract"
e2e_summary
