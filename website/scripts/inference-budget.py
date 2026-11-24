"""Produce the paired two-budget native YOLOX-Nano watch reports for Juniper House.

Runs `fss-event watch` with pure-Rust `MOD-YOLOXNANO-001` (`models/yolox-nano/yolox_nano.fmpk`)
over the same retained porch recording (`complete.mkv`, segments 16..27) under two fixed
inference budgets (`--detector-max-inferences 1` vs `2`, `--detector-frames-per-track 2`),
exports both native watch reports and verified pure-Rust JPEG frames for the evaluated
segments, checks zero leaked host paths, and seals `replay.json`.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
PUBLIC = Path(__file__).resolve().parents[1] / "public"
INTRUSION = PUBLIC / "watch/intrusion"
DROPOUT = PUBLIC / "watch/delivery-dropout"
MODEL_SRC = REPO / "models/yolox-nano/yolox_nano.fmpk"

SITE = "site:juniper-house"
FPS = 8
START_NS = 100_000_000_000
WINDOW_FIRST_SEGMENT = 16
WINDOW_SEGMENT_COUNT = 12
FRAMES_PER_TRACK = 2
TICK_NS = 125_000_000  # 1 / 8 s


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def parse_kv(data: bytes) -> dict[str, str]:
    return dict(
        line.split("=", 1) for line in data.decode("utf-8").splitlines() if "=" in line
    )


def build(out: Path, work: Path, bins: Path) -> None:
    def run_cmd(*args: object) -> subprocess.CompletedProcess[bytes]:
        res = subprocess.run(
            [str(a) for a in args],
            cwd=work,
            capture_output=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Command failed ({res.returncode}): {args}\n"
                f"STDOUT: {res.stdout.decode(errors='replace')}\n"
                f"STDERR: {res.stderr.decode(errors='replace')}"
            )
        return res

    def save_ok(name: str, binary: str, *args: object) -> bytes:
        res = run_cmd(bins / binary, *args)
        (out / name).write_bytes(res.stdout)
        return res.stdout

    scene_path = INTRUSION / "scene.json"
    scene = json.loads(scene_path.read_bytes())
    dropout_manifest = json.loads((DROPOUT / "replay.json").read_bytes())
    mkv_src = DROPOUT / "complete.mkv"
    mkv_sha = sha256_file(mkv_src)
    if mkv_sha != dropout_manifest["files"]["complete.mkv"]:
        raise ValueError("complete.mkv digest differs from delivery-dropout manifest")
    if dropout_manifest["model"] != scene["source_blend_sha256"]:
        raise ValueError("delivery-dropout house blend differs from intrusion scene")

    model_sha = "sha256:" + sha256_file(MODEL_SRC)
    shutil.copyfile(mkv_src, work / "complete.mkv")
    # Copy the model package into `work` as a regular file under a relative name so
    # `publish_command` inside the native watch reports never embeds a host path.
    shutil.copyfile(MODEL_SRC, work / "yolox_nano.fmpk")
    rel_root = Path("deployment")

    # 1. Import complete.mkv into a clean deployment root.
    imp_bytes = save_ok(
        "porch-import.txt",
        "fss-file",
        "import",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--input",
        "complete.mkv",
        "--sensor",
        "sensor:porch",
        "--stream",
        "stream:delivery",
        "--media-format",
        "mkvavc",
        "--receive-time-ns",
        str(START_NS + 10_000_000_000),
        "--capture-start-ns",
        str(START_NS),
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        str(FPS),
    )
    imp = parse_kv(imp_bytes)
    import_id = imp["import_identity"]

    # 2. Run native fss-event watch under two fixed inference budgets (1 vs 2).
    reports = {}
    for budget in (1, 2):
        raw = save_ok(
            f"watch-budget-{budget}.json",
            "fss-event",
            "watch",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--interpretation",
            "ycbcr",
            "--zone",
            "porch:0,0,640,360",
            "--pixel-threshold",
            "12",
            "--threshold-sigma",
            "2",
            "--min-region-pixels",
            "100",
            "--confirmation-hits",
            "2",
            "--first-segment",
            str(WINDOW_FIRST_SEGMENT),
            "--segment-count",
            str(WINDOW_SEGMENT_COUNT),
            "--detector-package",
            "yolox_nano.fmpk",
            "--detector-digest",
            model_sha,
            "--detector-max-inferences",
            str(budget),
            "--detector-frames-per-track",
            str(FRAMES_PER_TRACK),
        )
        reports[budget] = json.loads(raw.decode("utf-8"))

    c1 = reports[1]["detector_cascade"]
    c2 = reports[2]["detector_cascade"]
    inferred_1 = c1["inferred_segments"]
    inferred_2 = c2["inferred_segments"]
    newly_evaluated = [seg for seg in inferred_2 if seg not in inferred_1]
    if len(inferred_1) != 1 or len(inferred_2) != 2 or len(newly_evaluated) != 1:
        raise ValueError(
            f"Expected 1 vs 2 inferred segments, got {inferred_1} vs {inferred_2}"
        )

    # 3. Export verified pure-Rust JPEG frames for both evaluated segments.
    exported_frames = {}
    for seg in inferred_2:
        jpg_path = out / f"frame-{seg}.jpg"
        receipt_bytes = save_ok(
            f"frame-{seg}-export.txt",
            "fss-file",
            "export-movie",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--start-movie-tick",
            str(seg * TICK_NS),
            "--end-movie-tick",
            str((seg + 1) * TICK_NS),
            "--interpretation",
            "ycbcr",
            "--output",
            str(jpg_path),
            "--output-format",
            "mjpeg",
        )
        os.chmod(jpg_path, 0o644)
        fields = parse_kv(receipt_bytes)
        if fields["mjpeg_sha256"] != "sha256:" + sha256_file(jpg_path):
            raise ValueError(f"frame-{seg}.jpg digest mismatch")
        exported_frames[str(seg)] = {
            "segment": seg,
            "seconds": seg / FPS,
            "jpgFile": f"frame-{seg}.jpg",
            "jpgBytes": jpg_path.stat().st_size,
            "jpgSha256": fields["mjpeg_sha256"],
            "exportReceipt": f"frame-{seg}-export.txt",
        }

    # Ensure zero host paths leak into any generated text or JSON file.
    forbidden = [str(work), "/data/", "/home/", "/tmp/"]
    for artifact in sorted(out.iterdir()):
        if artifact.suffix in {".json", ".txt"}:
            body = artifact.read_text(encoding="utf-8")
            for needle in forbidden:
                if needle in body:
                    raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")

    manifest = {
        "schema": "fss.website.inference_budget.v1",
        "site": SITE,
        "sensorId": "sensor:porch",
        "sceneSha256": sha256_file(scene_path),
        "model": scene["source_blend_sha256"],
        "sourceMovieSha256": mkv_sha,
        "sourceMovieBytes": mkv_src.stat().st_size,
        "importIdentity": import_id,
        "fps": FPS,
        "windowSegments": [WINDOW_FIRST_SEGMENT, WINDOW_FIRST_SEGMENT + WINDOW_SEGMENT_COUNT - 1],
        "detectorModelId": c2["model_id"],
        "detectorGeneration": c2["generation"],
        "detectorPackageSha256": model_sha,
        "detectorPackageBytes": MODEL_SRC.stat().st_size,
        "framesPerTrack": FRAMES_PER_TRACK,
        "budgets": [1, 2],
        "inferredSegmentsByBudget": {"1": inferred_1, "2": inferred_2},
        "newlyEvaluatedSegments": newly_evaluated,
        "frames": exported_frames,
        "files": {f.name: sha256_file(f) for f in sorted(out.iterdir()) if f.is_file()},
    }
    (out / "replay.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    dest = args.destination.resolve()
    if dest.exists():
        parser.error("Choose a new destination; preserve existing evidence.")
    bins = Path(os.environ["FSS_BIN_DIR"]).resolve()
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        root = Path(tmp)
        stage = root / "public"
        stage.mkdir()
        build(stage, root, bins)
        checker = Path(__file__).with_name("check-inference-budget.mjs")
        if checker.exists():
            subprocess.run(
                ["node", str(checker), str(stage), str(DROPOUT), str(INTRUSION)],
                check=True,
            )
        stage.rename(dest)
