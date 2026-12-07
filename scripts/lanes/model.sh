#!/usr/bin/env bash
# model claim lane — inference, detector cascade and stream-detector contracts.
#
# No weights are downloaded: the suites pin behaviour against retained fixtures and registered
# identities only.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

"${RUN[@]}" cargo --offline test --locked -q -p fss-reference \
  --test fss_139_scalar_detector_executor_contract \
  --test fss_140_scratch_planner_contract \
  --test fss_141_kernel_dispatch_receipts_contract \
  --test fss_142_packed_tiled_matrix_kernels_contract \
  --test fss_143_preprocess_postprocess_fusion_contract \
  --test fss_150_thermal_pressure_scheduler_contract \
  --test model_invariants_proof_contract \
  --test test_model_host_001_proof_family
"${RUN[@]}" cargo --offline test --locked -q -p fss-cli \
  --test inference_cli_contract \
  --test detector_cascade_cli_contract \
  --test watch_stream_detector_cli
# TEST-MODEL-HOST-001 (`fss-x4a.28.10`, mandatory before GATE-050):
# OOM, hang, crash, malformed output, cleanup, privacy proof family + GATE-050 manifest verifier.
# MODEL-INV-008 (`fss-x4a.14.23.14`, mandatory before QL-MODEL-001 / WP-080):
# Hard 8-axis model resource envelopes (input, pixels, tokens, activation, scratch, work, deadline, output + bounded queue).
# SLO-QUIESCENCE-001 (`fss-x4a.30.57`, GATE-010): zero owned tasks/processes/descriptors after bounded shutdown.
"${RUN[@]}" cargo --offline test -q -p fss-tensor \
  --test buffer_accounting_contract \
  --test canonical_tensor_family \
  --test doc_039_mechanical_sympathy_contract \
  --test doc_054_pyramid_tile_accel_contract \
  --test frame_pool_contract \
  --test source_to_tensor_lineage_contract \
  --test tensor_core_contract \
  --test test_model_host_001_proof_family \
  --test model_inv_008_hard_resource_envelopes \
  --test slo_quiescence_001_qualification_contract
# Calibrated multi-sensor evidence fusion & counterfactual ablation contracts (`fss-x4a.16.9`, FORMAL-005):
"${RUN[@]}" cargo --offline test -q -p fss-fusion \
  --test ablation_contract \
  --test fusion_contract
# WP-090 pure-Rust perception cascade contracts (FSS-076/077/078/079/080, OPENSET-NOVELTY-001),
# SLO-DETECT-001 (GATE-060), and fast zero-socket Model IR / ONNX operator contracts (FSS-072..074, FSS-146):
"${RUN[@]}" cargo --offline test -q -p fss-twin \
  --test fss_078_activity_sentinel_gate
"${RUN[@]}" cargo --offline test -q -p fss-model-ir \
  --test fss_076_detector_segmenter_candidate \
  --test fss_077_tracker_candidate \
  --test fss_079_open_vocab_verifier \
  --test fss_080_perception_eval_harness \
  --test invocation_property_family \
  --test memory_plan_contract \
  --test model_accelerator_contract \
  --test model_ir_contract \
  --test model_ir_v2_contract \
  --test model_lifecycle_contract \
  --test model_quantization_contract \
  --test onnx_artifact_export \
  --test onnx_detector_blocks_execution \
  --test onnx_dfl_execution \
  --test onnx_gemm_execution \
  --test onnx_pad_execution \
  --test onnx_padding_execution \
  --test onnx_pooling_execution \
  --test onnx_preprocess_execution \
  --test onnx_shape_program_execution \
  --test onnx_structure_execution \
  --test openset_novelty_001 \
  --test quotas_family \
  --test resize_coordinates_standalone \
  --test resize_linear_coordinates_standalone \
  --test slo_detect_001_qualification_contract
# FSS-144/FSS-145 differential oracle harness + shared optimized/scalar executor reference tests (run once):
"${RUN[@]}" cargo --offline test -q -p fss-model-ir \
  --test model_differential_harness_contract
# Remaining 13 pure-Rust Model IR contract & ONNX operator suites (skip duplicated #[path]-included executor unit tests already verified above):
"${RUN[@]}" cargo --offline test -q -p fss-model-ir \
  --test model_invariants_contract \
  --test model_runtime_contracts_suite \
  --test model_scheduler_contract \
  --test onnx_attention_execution \
  --test onnx_batch_normalization_execution \
  --test onnx_broadcast_execution \
  --test onnx_clip_execution \
  --test onnx_conv_transpose_execution \
  --test onnx_hard_sigmoid_execution \
  --test onnx_leaky_relu_execution \
  --test onnx_normalization_execution \
  --test onnx_resize_execution \
  --test unary_math_execution \
  -- --skip optimized_executor:: --skip scalar_executor::
