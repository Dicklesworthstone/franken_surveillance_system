"""Publish the verified Juniper House stereo covariance ellipsoid bundle under public/watch/stereo-ellipse/.

Copies the already-qualified native fss-scene-fuse reports, queries, rig, capture metadata,
and rendered frames from public/stereo/ (verifying every SHA-256), emits the explicit
single-camera missing-estimate refusal fixture derived from query-24.json, seals replay.json,
and runs the deterministic Node replay check (fss-juniper-ellipse-bnh91).
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

WEB = Path(__file__).resolve().parents[1]
SOURCE_STEREO = WEB / "public/stereo"
FRAMES = [24, 28, 38]


def sha256_pin(path: Path) -> str:
    return "sha256:" + sha256(path.read_bytes()).hexdigest()


def build(out: Path) -> None:
    capture = json.loads((SOURCE_STEREO / "capture.json").read_text())
    rig = json.loads((SOURCE_STEREO / "rig.json").read_text())

    if rig.get("schema") != "fss.scene_camera_rig.v1" or rig.get("coordinate_frame") != "RH_Z_UP":
        raise ValueError("Unexpected stereo rig schema or coordinate frame")
    if rig.get("source_scene_digest") != sha256_pin(SOURCE_STEREO / "capture.json"):
        raise ValueError("Stereo rig source_scene_digest does not match capture.json")

    copied_names = ["capture.json", "rig.json"]
    for f in FRAMES:
        copied_names.extend([
            f"query-{f}.json",
            f"report-{f}.json",
            f"garden-{f}.png",
            f"patio-{f}.png",
        ])

    for name in copied_names:
        src = SOURCE_STEREO / name
        if not src.is_file():
            raise FileNotFoundError(f"Missing required stereo proof asset: {src}")
        shutil.copyfile(src, out / name)

    # Emit explicit single-camera missing-estimate fixture derived from query-24.json and report-24.json.
    q24 = json.loads((out / "query-24.json").read_text())
    r24 = json.loads((out / "report-24.json").read_text())["report"]
    single_obs = q24["hypotheses"][0]["observations"][0]
    missing_fixture = {
        "schema": "fss.website.stereo_missing_estimate.v1",
        "frame": 24,
        "reference_time_ns": r24["reference_time_ns"],
        "derivedFromQuery": "query-24.json",
        "derivedFromQuerySha256": sha256_pin(out / "query-24.json"),
        "outcome": "refused",
        "knowledge": "unknown",
        "reason": "insufficient_views_single_camera",
        "detail": (
            "Only one camera view (garden) is supplied; fss-scene-fuse triangulation requires "
            "min_views=2. No 3D point or covariance ellipsoid is estimated or rendered."
        ),
        "retainedObservation": single_obs,
        "omittedCamera": "patio",
        "estimate": None,
        "assumptions": r24["assumptions"],
    }
    (out / "missing-estimate.json").write_text(json.dumps(missing_fixture, indent=2) + "\n")

    files = {
        p.name: sha256_pin(p)
        for p in sorted(out.iterdir())
        if p.is_file() and p.name != "replay.json"
    }
    manifest = {
        "schema": "fss.website.stereo_ellipse.v1",
        "fps": capture["fps"],
        "coordinateFrameNative": "RH_Z_UP",
        "coordinateFrameDisplay": "RH_Y_UP",
        "frames": FRAMES,
        "files": files,
    }
    (out / "replay.json").write_text(json.dumps(manifest, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        type=Path,
        default=WEB / "public/watch/stereo-ellipse",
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
            ["node", str(Path(__file__).with_name("check-stereo-ellipse.mjs")), str(stage)],
            check=True,
        )
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)


if __name__ == "__main__":
    main()
