"""Generate the verified Juniper House resolution-grid detector bundle under public/watch/resolution-grid/.

Pins the original Juniper Court Frame 24 image (`public/stereo/garden-24.png`, 896x504),
resamples it with an explicit documented recipe onto three downsampled input grids
(`192x108`, `48x27`, `32x18`) alongside the original `896x504` reference grid, runs native
`fss-file import` and `fss-event watch` with pure-Rust `MOD-YOLOXNANO-001`
(`models/yolox-nano/yolox_nano.fmpk`) on every supported grid, produces nearest-neighbor pixel
crops, retains three real native unsupported-size refusals (`4160x64` axis ceiling, `2560x1680`
pixel ceiling, and `896x504` under `--max-dimension 512`), verifies zero leaked host paths,
and seals `replay.json` (fss-juniper-resolution-ymlh3).
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from PIL import Image

REPO = Path(__file__).resolve().parents[2]
WEB = Path(__file__).resolve().parents[1]
STEREO = WEB / "public/stereo"
MODEL_SRC = REPO / "models/yolox-nano/yolox_nano.fmpk"
SOURCE_PNG = STEREO / "garden-24.png"
SOURCE_MARK = STEREO / "garden-24-mark.json"

SITE = "site:juniper-house"
FPS = 24
START_NS = 1763104439000000000
RECEIVE_NS = 1763104440000000000

# Original 896x504 reference plus three documented 16:9 downsampled grids.
SUPPORTED_GRIDS = [
    {
        "id": "896x504",
        "width": 896,
        "height": 504,
        "role": "original",
        "label": "896 x 504",
        "shortNote": "Original 1.00x · 4 proposals",
        "minRegionPixels": 64,
    },
    {
        "id": "192x108",
        "width": 192,
        "height": 108,
        "role": "downsampled",
        "label": "192 x 108",
        "shortNote": "0.21x · ball disappears",
        "minRegionPixels": 16,
    },
    {
        "id": "48x27",
        "width": 48,
        "height": 27,
        "role": "downsampled",
        "label": "48 x 27",
        "shortNote": "0.05x · 1 player only",
        "minRegionPixels": 4,
    },
    {
        "id": "32x18",
        "width": 32,
        "height": 18,
        "role": "downsampled",
        "label": "32 x 18",
        "shortNote": "0.04x · 0 classes proposed",
        "minRegionPixels": 4,
    },
]

# Three real unsupported-size contract probes executed through native `fss-event watch`.
UNSUPPORTED_PROBES = [
    {
        "id": "axis-4160x64",
        "width": 4160,
        "height": 64,
        "maxDimensionOverride": None,
        "contractRule": "DecodeLimits::default().maximum_dimension = 4096 px per axis",
        "reasonSummary": "Width 4160 exceeds hard 4096 px axis ceiling even though pixel count (266,240) is small",
    },
    {
        "id": "pixels-2560x1680",
        "width": 2560,
        "height": 1680,
        "maxDimensionOverride": None,
        "contractRule": "DecodeLimits::default().maximum_pixels = 4,194,304 luma samples",
        "reasonSummary": "Both axes fit under 4096, but 2560 x 1680 = 4,300,800 pixels exceeds the 4,194,304-pixel ceiling",
    },
    {
        "id": "narrowed-maxdim-512",
        "width": 896,
        "height": 504,
        "maxDimensionOverride": 512,
        "contractRule": "Explicit caller ceiling --max-dimension 512 (never silently downsamples)",
        "reasonSummary": "Original 896 x 504 frame is refused when operator narrows --max-dimension to 512",
    },
]

# Normalized nearest-neighbor crop region focusing on both players and the basketball in flight.
CROP_NORM = {"x0": 0.34, "y0": 0.22, "x1": 0.72, "y1": 0.88}

# Authored scene objects in Juniper Court Frame 24 (distinct from COCO-80 detector labels!).
SCENE_OBJECTS = [
    {
        "id": "basketball",
        "sceneName": "Basketball (24 cm orange sphere in flight)",
        "expectedCocoLabel": "sports ball",
        "referenceWidthPx896": 22.1,
        "referenceHeightPx896": 20.5,
        "centerNorm": [413.4867 / 896.0, 247.3499 / 504.0],
    },
    {
        "id": "far-player",
        "sceneName": "Far courtyard player (striped shirt)",
        "expectedCocoLabel": "person",
        "referenceWidthPx896": 49.7,
        "referenceHeightPx896": 137.1,
        "centerNorm": [366.2 / 896.0, 199.6 / 504.0],
    },
    {
        "id": "near-player",
        "sceneName": "Near courtyard player (purple shirt)",
        "expectedCocoLabel": "person",
        "referenceWidthPx896": 78.8,
        "referenceHeightPx896": 228.4,
        "centerNorm": [579.0 / 896.0, 334.2 / 504.0],
    },
    {
        "id": "planter-tree",
        "sceneName": "Courtyard potted citrus tree",
        "expectedCocoLabel": "potted plant",
        "referenceWidthPx896": 153.9,
        "referenceHeightPx896": 155.2,
        "centerNorm": [431.1 / 896.0, 92.1 / 504.0],
    },
]


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def resolve_bin(name: str) -> Path:
    candidates = []
    if env_dir := os.environ.get("FSS_BIN_DIR"):
        candidates.append(Path(env_dir) / name)
    candidates.extend(
        [
            Path(f"/data/cargo-targets/release/{name}"),
            Path(f"/data/cargo-targets/debug/{name}"),
            REPO / f"target/release/{name}",
            REPO / f"target/debug/{name}",
        ]
    )
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(f"Could not find executable `{name}`; set FSS_BIN_DIR or build it.")


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def make_nn_crop(grid_img: Image.Image, out_png: Path, target_width: int = 380) -> dict:
    """Crop the players+ball region from a grid and upscale by nearest-neighbor for crisp pixels."""
    w, h = grid_img.size
    x0 = max(0, int(round(CROP_NORM["x0"] * w)))
    y0 = max(0, int(round(CROP_NORM["y0"] * h)))
    x1 = min(w, max(x0 + 1, int(round(CROP_NORM["x1"] * w))))
    y1 = min(h, max(y0 + 1, int(round(CROP_NORM["y1"] * h))))
    cropped = grid_img.crop((x0, y0, x1, y1))
    cw, ch = cropped.size
    scale = max(1, int(round(target_width / cw)))
    upscaled = cropped.resize((cw * scale, ch * scale), Image.Resampling.NEAREST)
    upscaled.save(out_png, format="PNG", optimize=True)
    return {
        "cropPixels": [x0, y0, x1, y1],
        "cropSize": [cw, ch],
        "nearestMagnification": scale,
        "outputSize": [cw * scale, ch * scale],
    }


def write_json(path: Path, obj: object) -> None:
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def build(out: Path) -> None:
    fss_file = resolve_bin("fss-file")
    fss_event = resolve_bin("fss-event")

    if not SOURCE_PNG.is_file():
        raise FileNotFoundError(f"Missing source frame: {SOURCE_PNG}")
    if not MODEL_SRC.is_file():
        raise FileNotFoundError(f"Missing model package: {MODEL_SRC}")

    src_bytes = SOURCE_PNG.read_bytes()
    src_sha = sha256_bytes(src_bytes)
    shutil.copyfile(SOURCE_PNG, out / "original-896x504.png")
    model_sha = sha256_file(MODEL_SRC)
    model_bytes = MODEL_SRC.stat().st_size
    ball_mark = json.loads(SOURCE_MARK.read_text(encoding="utf-8"))
    if ball_mark["source"] != src_sha:
        raise ValueError("garden-24-mark.json source digest mismatch")

    src_img = Image.open(SOURCE_PNG).convert("RGB")
    if src_img.size != (896, 504):
        raise ValueError(f"Unexpected source frame dimensions: {src_img.size}")

    grid_results = []
    refusal_results = []

    with tempfile.TemporaryDirectory(prefix="fss-resolution-grid-") as tmp_str:
        work = Path(tmp_str)
        # Copy model package under relative name inside work dir so native watch reports never embed host paths.
        shutil.copyfile(MODEL_SRC, work / "yolox_nano.fmpk")

        # 1. Process all 4 supported grids (896x504 + 3 downsampled grids).
        for spec in SUPPORTED_GRIDS:
            gid = spec["id"]
            w, h = spec["width"], spec["height"]
            grid_img = (
                src_img.copy()
                if (w, h) == src_img.size
                else src_img.resize((w, h), Image.Resampling.BILINEAR)
            )
            bg_img = Image.new("RGB", (w, h), (114, 114, 114))

            jpg_name = f"grid-{gid}.jpg"
            crop_name = f"crop-{gid}.png"
            report_name = f"watch-{gid}.json"
            import_name = f"import-{gid}.txt"

            grid_jpg_path = out / jpg_name
            grid_img.save(grid_jpg_path, format="JPEG", quality=92, subsampling=2)
            bg_jpg_path = work / f"bg-{gid}.jpg"
            bg_img.save(bg_jpg_path, format="JPEG", quality=92, subsampling=2)

            # Build nearest-neighbor magnified crop directly from the exact JPEG-decoded grid!
            decoded_grid_img = Image.open(grid_jpg_path).convert("RGB")
            crop_meta = make_nn_crop(decoded_grid_img, out / crop_name)

            mjpeg_rel = Path(f"clip-{gid}.mjpeg")
            (work / mjpeg_rel).write_bytes(
                bg_jpg_path.read_bytes() * 3 + grid_jpg_path.read_bytes() * 3
            )

            rel_root = Path(f"deploy-{gid}")
            (work / rel_root).mkdir()

            imp_res = subprocess.run(
                [
                    str(fss_file),
                    "import",
                    "--root",
                    str(rel_root),
                    "--site",
                    SITE,
                    "--input",
                    str(mjpeg_rel),
                    "--sensor",
                    "sensor:garden",
                    "--stream",
                    f"stream:grid-{gid}",
                    "--media-format",
                    "mjpeg",
                    "--receive-time-ns",
                    str(RECEIVE_NS),
                    "--capture-start-ns",
                    str(START_NS),
                    "--capture-uncertainty-ns",
                    "1000000",
                    "--assumed-fps",
                    str(FPS),
                ],
                cwd=work,
                capture_output=True,
                text=True,
                check=True,
            )
            (out / import_name).write_text(imp_res.stdout, encoding="utf-8")
            imp_kv = parse_kv(imp_res.stdout)

            watch_res = subprocess.run(
                [
                    str(fss_event),
                    "watch",
                    "--root",
                    str(rel_root),
                    "--site",
                    SITE,
                    "--import-id",
                    imp_kv["import_identity"],
                    "--interpretation",
                    "ycbcr",
                    "--zone",
                    f"court:0,0,{w},{h}",
                    "--pixel-threshold",
                    "10",
                    "--threshold-sigma",
                    "2",
                    "--min-region-pixels",
                    str(spec["minRegionPixels"]),
                    "--confirmation-hits",
                    "2",
                    "--work-units",
                    "4000000000",
                    "--detector-package",
                    "yolox_nano.fmpk",
                    "--detector-digest",
                    model_sha,
                    "--detector-max-inferences",
                    "1",
                    "--detector-frames-per-track",
                    "1",
                    "--detector-min-iou-ppm",
                    "1",
                ],
                cwd=work,
                capture_output=True,
                text=True,
                check=True,
            )
            (out / report_name).write_text(watch_res.stdout, encoding="utf-8")
            report = json.loads(watch_res.stdout)

            dc = report["detector_cascade"]
            inferred_frames = [f for f in dc["frames"] if f.get("status") == "inferred"]
            if len(inferred_frames) != 1:
                raise RuntimeError(f"Expected 1 inferred frame for {gid}, got {len(inferred_frames)}")
            inf = inferred_frames[0]

            scale_factor = w / 896.0
            grid_results.append(
                {
                    "id": gid,
                    "role": spec["role"],
                    "label": spec["label"],
                    "shortNote": spec["shortNote"],
                    "width": w,
                    "height": h,
                    "pixels": w * h,
                    "scaleRelativeTo896": scale_factor,
                    "estimatedBallPx": round(22.1 * scale_factor, 2),
                    "estimatedFarPlayerHeightPx": round(137.1 * scale_factor, 1),
                    "estimatedNearPlayerHeightPx": round(228.4 * scale_factor, 1),
                    "gridJpgFile": jpg_name,
                    "gridJpgBytes": grid_jpg_path.stat().st_size,
                    "gridJpgSha256": sha256_file(grid_jpg_path),
                    "cropPngFile": crop_name,
                    "cropPngSha256": sha256_file(out / crop_name),
                    "crop": crop_meta,
                    "importReceiptFile": import_name,
                    "importIdentity": imp_kv["import_identity"],
                    "watchReportFile": report_name,
                    "watchReportSha256": sha256_file(out / report_name),
                    "inferredSegment": inf["segment"],
                    "executedMacs": inf["executed_macs"],
                    "inferenceIdentity": inf["inference_identity"],
                    "detectionReportDigest": inf["detection_report_digest"],
                    "detectionCount": len(inf["detections"]),
                    "detections": [
                        {
                            "row": d["row"],
                            "classIndex": d["class_index"],
                            "label": d["label"],
                            "score": d["score"],
                            "boundsSubpixel": d["bounds_subpixel"],
                            "boundsPx": [round(v / 256.0, 2) for v in d["bounds_subpixel"]],
                        }
                        for d in inf["detections"]
                    ],
                }
            )

        # 2. Execute all 3 real unsupported-size contract refusal probes!
        for probe in UNSUPPORTED_PROBES:
            pid = probe["id"]
            w, h = probe["width"], probe["height"]
            p_img = (
                src_img.copy()
                if (w, h) == src_img.size
                else src_img.resize((w, h), Image.Resampling.BILINEAR)
            )
            p_jpg = work / f"refuse-{pid}.jpg"
            p_img.save(p_jpg, format="JPEG", quality=85, subsampling=2)
            p_mjpeg = Path(f"refuse-{pid}.mjpeg")
            (work / p_mjpeg).write_bytes(p_jpg.read_bytes() * 2)

            rel_root = Path(f"deploy-refuse-{pid}")
            (work / rel_root).mkdir()
            imp_res = subprocess.run(
                [
                    str(fss_file),
                    "import",
                    "--root",
                    str(rel_root),
                    "--site",
                    SITE,
                    "--input",
                    str(p_mjpeg),
                    "--sensor",
                    "sensor:garden",
                    "--stream",
                    f"stream:refuse-{pid}",
                    "--media-format",
                    "mjpeg",
                    "--receive-time-ns",
                    str(RECEIVE_NS),
                    "--capture-start-ns",
                    str(START_NS),
                    "--capture-uncertainty-ns",
                    "1000000",
                    "--assumed-fps",
                    str(FPS),
                ],
                cwd=work,
                capture_output=True,
                text=True,
                check=True,
            )
            imp_kv = parse_kv(imp_res.stdout)

            cmd = [
                str(fss_event),
                "watch",
                "--root",
                str(rel_root),
                "--site",
                SITE,
                "--import-id",
                imp_kv["import_identity"],
                "--interpretation",
                "ycbcr",
                "--zone",
                f"court:0,0,{min(w, 64)},{min(h, 64)}",
                "--work-units",
                "4000000000",
                "--detector-package",
                "yolox_nano.fmpk",
                "--detector-digest",
                model_sha,
                "--detector-max-inferences",
                "1",
            ]
            if probe["maxDimensionOverride"] is not None:
                cmd.extend(["--max-dimension", str(probe["maxDimensionOverride"])])

            ref_res = subprocess.run(cmd, cwd=work, capture_output=True, text=True)
            if ref_res.returncode == 0:
                raise RuntimeError(f"Unsupported-size probe {pid} unexpectedly succeeded!")

            refusal_id = None
            for line in ref_res.stderr.splitlines():
                if line.startswith("refusal_id="):
                    refusal_id = line.split("=", 1)[1].strip()
            ref_doc = {
                "schema": "fss.website.unsupported_size_refusal.v1",
                "id": pid,
                "width": w,
                "height": h,
                "pixels": w * h,
                "maxDimensionOverride": probe["maxDimensionOverride"],
                "contractRule": probe["contractRule"],
                "reasonSummary": probe["reasonSummary"],
                "importIdentity": imp_kv["import_identity"],
                "inputJpgSha256": sha256_file(p_jpg),
                "inputJpgBytes": p_jpg.stat().st_size,
                "exitCode": ref_res.returncode,
                "refusalId": refusal_id,
                "stderr": ref_res.stderr.strip(),
            }
            ref_file = f"refusal-{pid}.json"
            write_json(out / ref_file, ref_doc)
            refusal_results.append({**ref_doc, "receiptFile": ref_file})

        # Guard against host path leaks in every generated text/JSON file.
        forbidden = [str(work), "/data/", "/home/", "/tmp/", "/Users/"]
        for artifact in sorted(out.iterdir()):
            if artifact.suffix in {".json", ".txt"}:
                body = artifact.read_text(encoding="utf-8")
                for needle in forbidden:
                    if needle in body:
                        raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")

    summary = {
        "schema": "fss.website.resolution_grid_summary.v1",
        "site": SITE,
        "sourceFrame": {
            "path": "/watch/resolution-grid/original-896x504.png",
            "file": "original-896x504.png",
            "repoPath": "website/public/stereo/garden-24.png",
            "width": 896,
            "height": 504,
            "bytes": len(src_bytes),
            "sha256": src_sha,
            "authoredBallCenterPx": ball_mark["pixel"],
        },
        "resamplingRecipe": {
            "downsampleFilter": "Pillow Image.Resampling.BILINEAR (16:9 aspect preserved)",
            "jpegEncoding": "Baseline YCbCr 4:2:0 (quality=92, subsampling=2)",
            "cropMagnificationFilter": "Nearest-neighbor pixel replication (Image.Resampling.NEAREST + CSS pixelated)",
            "modelPreprocess": "Native fss-reference letterbox RGB to 416x416 (pad=114), scale_to_unit=false",
            "inputSizeContracts": {
                "maximumDimensionPerAxis": 4096,
                "maximumPixels": 4194304,
                "minimumDimensionPerAxis": 1,
                "silentDownsamplingAllowed": False,
            },
        },
        "modelPackage": {
            "modelId": "MOD-YOLOXNANO-001",
            "packagePath": "models/yolox-nano/yolox_nano.fmpk",
            "packageSha256": model_sha,
            "packageBytes": model_bytes,
            "labelSet": "COCO-80 (uncalibrated model proposals, never ground-truth scene identities)",
            "executedMacsPerInference": 1216897006,
        },
        "sceneObjects": SCENE_OBJECTS,
        "grids": grid_results,
        "unsupportedSizeRefusals": refusal_results,
    }
    write_json(out / "summary.json", summary)

    files = {
        p.name: sha256_file(p)
        for p in sorted(out.iterdir())
        if p.is_file() and p.name != "replay.json"
    }
    manifest = {
        "schema": "fss.website.resolution_grid.v1",
        "binaries": ["fss-file", "fss-event"],
        "sourceFrameSha256": src_sha,
        "modelPackageSha256": model_sha,
        "gridIds": [g["id"] for g in grid_results],
        "refusalIds": [r["id"] for r in refusal_results],
        "files": files,
    }
    write_json(out / "replay.json", manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        type=Path,
        default=WEB / "public/watch/resolution-grid",
    )
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    dest = args.destination.resolve()
    if dest.exists() and not args.overwrite:
        parser.error("Destination already exists; pass --overwrite to replace cleanly.")

    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / "stage"
        stage.mkdir()
        build(stage)
        subprocess.run(
            ["node", str(Path(__file__).with_name("check-resolution-grid.mjs")), str(stage)],
            check=True,
        )
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)


if __name__ == "__main__":
    main()
