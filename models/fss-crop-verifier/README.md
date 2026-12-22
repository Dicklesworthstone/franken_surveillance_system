# `MOD-FSS-CROP-VERIFIER-001` — second independent local crop verifier (`model:fss-crop-verifier-depthwise-mlp:v1`)

`fss_crop_verifier_v1.fmpk` is an immutable `FMPK` v1 model package (`RC-20`, `INV-055`). Its
deterministic builder is `build_crop_verifier_package` in
`crates/fss-reference/src/crop_verifier_package.rs`, and the committed archive bytes must equal
the builder's output bit-for-bit (`sha256:ff7bd44bad7df77b42e2453580b8ce91a046b3f48fef331e7311543a5aebf372`).

| Artifact | Content |
|---|---|
| manifest | `MOD-FSS-CROP-VERIFIER-001`, `model:fss-crop-verifier-depthwise-mlp:v1`, `cal:uncalibrated:none`, license `LicenseRef-FSS-First-Party` with text digest |
| `graph.fssir` | Canonical FSS Model IR: `Conv2d(3->16,3x3,s2)+ReLU -> DepthwiseConv(16,3x3,s2)+ReLU -> PointwiseConv(16->24,1x1)+ReLU -> MaxPool(4x4,s4) -> Reshape(1,384) -> MatMul(384,5)+Add` |
| `weights.safetensors` | 8 deterministic F32 spatial-spectral filter/classifier tensors (`stem_w/b`, `dw_w/b`, `pw_w/b`, `head_w/b`) |
| `crop_verifier_spec.bin` | Canonical spec binding `model_family:depthwise-separable-crop-verifier:v1`, `64x64` RGB crop input, and 5 output classes (`person`, `vehicle`, `package`, `animal`, `benign_foliage`) |
| `LICENSE` | First-party license text |

## Failure-Domain Independence (`INV-055`)

This verifier uses a completely independent architecture (`Depthwise-Separable CNN + ReLU + MaxPool + Linear`),
preprocessing (`64x64` zero-copy candidate ROI crop from `Arc<MaskedFrameView>`), and model-family failure domain
(`model_family:depthwise-separable-crop-verifier:v1`) from YOLOX-Nano (`model_family:yolox-nano-cspdarknet:v1`,
416x416 letterbox CSPDarknet+SiLU). It runs natively on `ScalarExecutor`, `OptimizedGraph` (`0-ULP`), and
`OptimizedQuantGraph` (`SymmetricInt8PerChannel` / `GroupWiseInt4WeightOnly` / `FastF32Simd`) in `< 2 ms` per crop.
