# SqueezeNet 1.1 (ImageNet-1k, 224x224) — `MOD-SQUEEZENET11-001`

FSS lowered the trained Apache-2.0 ONNX Model Zoo `squeezenet1_1_Opset17.onnx`
checkpoint offline into `fss-model-ir` and F32 Safetensors weights. This
reference package classifies crops into 1,000 ImageNet classes. It has no
deployment calibration or field accuracy claim (`RC-95`, `INV-055`).

## Review a recorded import

From the repository root, set `ROOT`, `SITE` and `IMPORT` to the deployment,
site ID and `import_identity` of a recording you have permission to review.
The first two segments must be readable.

```sh
fss-infer package-detect --root "$ROOT" --site "$SITE" --import-id "$IMPORT" \
  --first-segment 0 --frames 2 --interpretation ycbcr --threads 2 \
  --package models/yolox-nano/yolox_nano.fmpk \
  --package-digest sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74 \
  --review-package models/squeezenet11-verifier/squeezenet11_verifier_v1.fmpk \
  --review-package-digest sha256:3ed8f0e807686df4f88895be2c910c0abf4f5ad0438648ac35adb4efc439fe16 \
  --max-review-crops 2
```

All three review options are required together. The limit is 1–64 crops
**across the entire request**. Review is an unretained preview. Omit the
three options for the original detector output. Retention and sentinel
bursts cannot be combined with review.

The [report](../../schemas/package_proposal_review.v1.json) keeps the full
detector output. It processes proposals in display order, then in survivor
order within the frame. Each half-open box uses 1/256-pixel source coordinates.
Every covered pixel must be permitted by the current mask, including pixels
the 224×224 nearest-neighbor sampler skips. The report binds each row to its
segment, detector inference, crop, normalized input and full logits. Inspect
`unreviewed` even when the command succeeds. Zero proposals cannot certify
absence.

The detector's COCO class numbers and the classifier's ImageNet indices
are separate vocabularies. No correspondence is admitted. Each result says
`abstain`. The preview creates no event, accumulated statistical evidence
or alert. Use the direct `fss-infer` command for elapsed nanoseconds and
execution counters on stderr. These diagnostics include no live camera
queue or hypothesis publication.

To exercise both installed entry points with a disposable site, run
`FSS_BIN="$(command -v fss)" python3 -B tests/test_rc_t88_review.py -v`.

## Files & Digests

| File | SHA-256 | Notes |
|---|---|---|
| `squeezenet11_verifier_v1.fmpk` | `3ed8f0e807686df4f88895be2c910c0abf4f5ad0438648ac35adb4efc439fe16` | immutable `FMPK` v1 package, 5,659,303 bytes |
| `LICENSE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` | upstream Apache-2.0 license text |
| `NOTICE` | retained inside `.fmpk` | Apache-2.0 §4(b) notice + SqueezeNet BSD-3-Clause & TorchVision attribution |
| `LEGAL.md` | provenance & failure-domain gate | shared vs disjoint failure domains vs `MOD-YOLOXNANO-001` |

## Upstream Provenance & Internal Artifacts

- **Upstream ONNX:** `https://github.com/onnx/models/blob/main/Computer_Vision/squeezenet1_1_Opset17_torch_hub/squeezenet1_1_Opset17.onnx`
  (`sha256:fbb553444cab298bcac72cf623694e277dfe11d78662108f91ff46b6acb2cc5f`, 4,956,161 bytes, IR 8, opset 17).
- **Canonical IR (`graph.fssir`):** `sha256:54adcf8557a0462d816ee2382f9c2fc79fba74c077bb35b7fa67e8f9912c5fde` (zero new IR operators: `Conv2d`, `Relu`, `MaxPool2d`, `Concat`, `GlobalAveragePool`, `Flatten` -> `Reshape`).
- **Trained Weights (`weights.safetensors`):** `sha256:e02a9b88c062e6fac0e351533c25aa88ec1f6238262ee90100e8d9d98b128e1c` (54 F32 tensors: 52 upstream trained Conv weights/biases + 2 exact lowering constants).
- **Pure-Rust ONNX Importer Identity:** `sha256:ed57afa2575f15281ccdad5368425e0a2b052200df31b75b0d9e5c59d189bd97`.

## Orthogonality & Failure Domains (`INV-055`)

- **Model family domain:** `model_family:squeezenet11-fire-cnn:v1` (disjoint from `model_family:yolox-nano-cspdarknet:v1`).
- **Shared sensor domain:** Running `MOD-YOLOXNANO-001` + `MOD-SQUEEZENET11-001` on one camera shares optics, lighting, blur/obstruction, and codec; agreement NEVER implies multi-camera physical corroboration.
