# LEGAL & Weight Provenance Gate — `MOD-SQUEEZENET11-001` (`RC-95`)

| Field | Value |
|---|---|
| **Model Registry ID** | `MOD-SQUEEZENET11-001` |
| **Immutable Generation** | `model:squeezenet11-verifier:imagenet1k:224:onnx-opset17:fss-ir-v1:f32:g1` |
| **Architecture Family (Disjoint Failure Domain)** | `model_family:squeezenet11-fire-cnn:v1` (Fire-module squeeze/expand CNN; disjoint from `model_family:yolox-nano-cspdarknet:v1`) |
| **Upstream Distribution** | ONNX Model Zoo (`https://github.com/onnx/models`, `Computer_Vision/squeezenet1_1_Opset17_torch_hub/squeezenet1_1_Opset17.onnx`) |
| **Upstream ONNX SHA-256** | `sha256:fbb553444cab298bcac72cf623694e277dfe11d78662108f91ff46b6acb2cc5f` (4,956,161 bytes) |
| **SPDX License** | `Apache-2.0` (full text retained in [`LICENSE`](LICENSE), `sha256:cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`) |
| **Attribution Notice** | [`NOTICE`](NOTICE) (Apache-2.0 §4(b) modification record + SqueezeNet BSD-3-Clause & TorchVision attribution) |
| **Training Corpus Disclosure** | ImageNet-1k (ILSVRC2012) — distinct from YOLOX-Nano's COCO-80 detection training corpus |
| **Runtime Downloads** | Prohibited (`AGENTS.md`); loaded strictly from operator-supplied file with pinned SHA-256 |
| **Foreign Production Runtime** | None; lowered offline into frozen pure-Rust `fss-model-ir` and executed strictly in `#![forbid(unsafe_code)]` Rust |
| **Field Calibration & Quality Claim** | `cal:uncalibrated:none` / `quality_claim: "none"` — conformance-qualified reference verifier only; zero surveillance precision/recall claim until `GATE-080` passes on a sealed consented multi-property corpus |

## Shared vs Disjoint Failure Domains (`INV-055`)

- **Disjoint relative to `MOD-YOLOXNANO-001`:** backbone topology (Fire squeeze/expand vs CSPDarknet+FPN), activation family (`ReLU` vs `SiLU`), pooling head (`GlobalAveragePool` vs anchor-free decoupled detection head), input geometry (`224x224` ImageNet-normalized crop vs `416x416` raw-255 BGR letterbox), and training corpus (ImageNet-1k vs COCO-80).
- **Shared relative to `MOD-YOLOXNANO-001` when run on one camera:** physical camera optics, sensor exposure/IR illumination, lens blur/obstruction, media codec, and power/network infrastructure. Running both models on one camera NEVER grants multi-camera physical corroboration.
