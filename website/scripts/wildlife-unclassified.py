"""Generate the Juniper House 'Why the raccoon went unclassified' exhibit from native FSS binaries.

Re-imports the exact current Juniper House wildlife recording (`public/evidence/wildlife.mjpeg`,
derived from `public/films/wildlife.mp4`, 48 segments at 4 fps, 160x90, sensor:garden), verifies
that default `fss-event watch` reproduces the exact unchanged zero confirmed zone-track result
recorded in `public/evidence/wildlife.json` (`foreground_boxes: 0`, `confirmed_tracks: 0`,
`candidate_count: 0`, `detector_cascade.inference_count: 0`, `absence_certifiable: false`),
and runs two read-only diagnostic sensitivity probes on the SAME retained `import_identity` with
pure-Rust `MOD-YOLOXNANO-001` to show both the animal's real sub-threshold foreground trace and
why the model never guesses its class (`0` detections on peak segment 29; unassociated background
`bird` box on approach segment 14; COCO-80 has no `raccoon` class).

Run from any directory with FSS_BIN_DIR pointing to `fss-file` and `fss-event`.
The destination directory must not already exist.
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
WEB = Path(__file__).resolve().parents[1]
PUBLIC = WEB / "public"
MODEL_SRC = REPO / "models/yolox-nano/yolox_nano.fmpk"
MODEL_PIN = "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74"

WILDLIFE_MJPEG = PUBLIC / "evidence/wildlife.mjpeg"
WILDLIFE_JSON = PUBLIC / "evidence/wildlife.json"
WILDLIFE_FILM = PUBLIC / "films/wildlife.mp4"
RIG_JSON = PUBLIC / "films/rig.json"

SITE = "site:juniper-demo"
SENSOR = "sensor:garden"
STREAM = "stream:wildlife-garden"
NATIVE_FPS = 4
DURATION_S = 12.0
KEY_SEGMENTS = (14, 23, 29, 37)
BEST_SEGMENT = 29

# Exact scripted path & zone from website/lib/scenarios.js (author ground truth, separate from FSS).
SCENE_LABEL = {
    "source": "Authored scene script (website/lib/scenarios.js & public/films/rig.json)",
    "subject": "Raccoon",
    "kind": "Animal",
    "localTime": "21:16",
    "zoneName": "Garden bins",
    "zoneBounds": [-8.5, -5.4, 0.4, 3.6],
    "cameraPosition": [-5.64, 2.35, -2.25],
    "cameraTarget": [-7.3, 0.4, 3.2],
    "cameraFov": 75,
    "path": [
        [0.0, -8.9, 6.8],
        [3.0, -8.1, 4.6],
        [6.6, -6.8, 1.8],
        [8.7, -6.8, 1.8],
        [12.0, -8.4, 5.5],
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def parse_kv(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


def split_mjpeg_frames(data: bytes) -> list[bytes]:
    frames: list[bytes] = []
    pos = 0
    while True:
        start = data.find(b"\xff\xd8", pos)
        if start < 0:
            break
        end = data.find(b"\xff\xd9", start + 2)
        if end < 0:
            break
        frames.append(data[start : end + 2])
        pos = end + 2
    return frames


def invert_3x3(m: list[float]) -> list[float]:
    a, b, c, d, e, f, g, h, i = m
    ca = e * i - f * h
    cb = -(d * i - f * g)
    cc = d * h - e * g
    cd = -(b * i - c * h)
    ce = a * i - c * g
    cf = -(a * h - b * g)
    cg = b * f - c * e
    ch = -(a * f - c * d)
    ci = a * e - b * d
    det = a * ca + b * cb + c * cc
    if abs(det) < 1e-12:
        raise ValueError("Singular imageToGround homography")
    return [ca / det, cd / det, cg / det, cb / det, ce / det, ch / det, cc / det, cf / det, ci / det]


def scripted_pos_at(t: float) -> tuple[float, float, bool]:
    pts = SCENE_LABEL["path"]
    a, b = pts[-2], pts[-1]
    for p0, p1 in zip(pts, pts[1:]):
        if t <= p1[0]:
            a, b = p0, p1
            break
    span = b[0] - a[0]
    frac = 0.0 if span <= 0 else max(0.0, min(1.0, (t - a[0]) / span))
    x = a[1] + (b[1] - a[1]) * frac
    z = a[2] + (b[2] - a[2]) * frac
    left, right, near, far = SCENE_LABEL["zoneBounds"]
    in_zone = (left <= x <= right) and (near <= z <= far)
    return (x, z, in_zone)


def visibility_at(vis_rows: list[dict], t: float) -> tuple[bool, bool]:
    vis = False
    in_zone = False
    for row in vis_rows:
        if row["time"] <= t + 1e-9:
            vis = bool(row["visible"])
            in_zone = bool(row["inZone"])
        else:
            break
    return (vis, in_zone)


def build(out: Path, work: Path, bins: Path) -> None:
    def run_cmd(*args: object) -> subprocess.CompletedProcess[bytes]:
        res = subprocess.run([str(a) for a in args], cwd=work, capture_output=True)
        if res.returncode != 0:
            raise RuntimeError(
                f"Command failed ({res.returncode}): {args}\n"
                f"STDOUT: {res.stdout.decode(errors='replace')}\n"
                f"STDERR: {res.stderr.decode(errors='replace')}"
            )
        return res

    if "sha256:" + sha256_file(MODEL_SRC) != MODEL_PIN:
        raise RuntimeError("Detector package digest mismatch vs pinned YOLOX-Nano")

    orig_report = json.loads(WILDLIFE_JSON.read_text(encoding="utf-8"))
    rig = json.loads(RIG_JSON.read_text(encoding="utf-8"))

    mjpeg_bytes = WILDLIFE_MJPEG.read_bytes()
    film_bytes = WILDLIFE_FILM.read_bytes()
    frames = split_mjpeg_frames(mjpeg_bytes)
    if len(frames) != 48:
        raise RuntimeError(f"Expected 48 MJPEG frames in wildlife.mjpeg, got {len(frames)}")

    (out / "wildlife.mjpeg").write_bytes(mjpeg_bytes)
    (out / "wildlife.mp4").write_bytes(film_bytes)
    for seg in KEY_SEGMENTS:
        still_path = out / f"seg-{seg}.jpg"
        still_path.write_bytes(frames[seg])
        os.chmod(still_path, 0o644)

    shutil.copyfile(WILDLIFE_MJPEG, work / "garden.mjpeg")
    shutil.copyfile(MODEL_SRC, work / "model.fmpk")

    imp_res = run_cmd(
        bins / "fss-file",
        "import",
        "--root",
        "deployment",
        "--site",
        SITE,
        "--input",
        "garden.mjpeg",
        "--sensor",
        SENSOR,
        "--stream",
        STREAM,
        "--media-format",
        "mjpeg",
        "--receive-time-ns",
        "1700000020000000000",
        "--capture-start-ns",
        "1700000000000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        str(NATIVE_FPS),
    )
    (out / "garden-import.txt").write_bytes(imp_res.stdout)
    imp_kv = parse_kv(imp_res.stdout.decode("utf-8"))
    import_id = imp_kv["import_identity"]
    if import_id != orig_report["import_identity"]:
        raise RuntimeError(
            f"Import identity drift vs public/evidence/wildlife.json: {import_id} != {orig_report['import_identity']}"
        )

    # 1. Canonical default watch: MUST match public/evidence/wildlife.json (0 foreground boxes, 0 confirmed zone tracks).
    default_res = run_cmd(
        bins / "fss-event",
        "watch",
        "--root",
        "deployment",
        "--site",
        SITE,
        "--import-id",
        import_id,
        "--interpretation",
        "ycbcr",
        "--zone",
        "image:0,0,160,90",
        "--detector-package",
        "model.fmpk",
        "--detector-digest",
        MODEL_PIN,
        "--detector-max-inferences",
        "2",
    )
    (out / "watch-default.json").write_bytes(default_res.stdout)
    default_watch = json.loads(default_res.stdout)
    if (
        default_watch["plan_digest"] != orig_report["plan_digest"]
        or default_watch["analysis_digest"] != orig_report["analysis_digest"]
        or default_watch["foreground_boxes"] != 0
        or default_watch["confirmed_tracks"] != 0
        or default_watch["candidate_count"] != 0
        or default_watch["detector_cascade"]["inference_count"] != 0
        or default_watch["event_kind"] != "unclassified"
        or default_watch["event_state"] != "indeterminate"
        or default_watch["absence_certifiable"] is not False
    ):
        raise RuntimeError("Canonical default watch drifted from unchanged zero confirmed zone-track result")

    # 2. Diagnostic peak probe (pixel-threshold=20, min-region-pixels=8) on the exact same import:
    #    Recovers the animal's foreground trace beside the bins (segs 27..34, entry seg 29 / +7.25 s)
    #    and runs pure-Rust MOD-YOLOXNANO-001 on seg 29 -> 0 detections, still unclassified/indeterminate.
    peak_res = run_cmd(
        bins / "fss-event",
        "watch",
        "--root",
        "deployment",
        "--site",
        SITE,
        "--import-id",
        import_id,
        "--interpretation",
        "ycbcr",
        "--zone",
        "image:0,0,160,90",
        "--pixel-threshold",
        "20",
        "--min-region-pixels",
        "8",
        "--detector-package",
        "model.fmpk",
        "--detector-digest",
        MODEL_PIN,
        "--detector-max-inferences",
        "2",
        "--detector-frames-per-track",
        "1",
    )
    (out / "watch-peak-probe.json").write_bytes(peak_res.stdout)
    peak_watch = json.loads(peak_res.stdout)
    if (
        peak_watch["import_identity"] != import_id
        or peak_watch["foreground_boxes"] <= 0
        or peak_watch["detector_cascade"]["inferred_segments"] != [BEST_SEGMENT]
        or peak_watch["event_kind"] != "unclassified"
        or peak_watch["event_state"] != "indeterminate"
    ):
        raise RuntimeError("Unexpected diagnostic peak probe result on wildlife import")

    # 3. Diagnostic approach probe (pixel-threshold=15, min-region-pixels=6) on the exact same import:
    #    Traces the moving animal earlier along the lawn (segs 12..47) and runs MOD-YOLOXNANO-001 on
    #    segs 14 & 15 -> background 'bird' box fails IoU association (outcome: no_association, supports: false).
    approach_res = run_cmd(
        bins / "fss-event",
        "watch",
        "--root",
        "deployment",
        "--site",
        SITE,
        "--import-id",
        import_id,
        "--interpretation",
        "ycbcr",
        "--zone",
        "image:0,0,160,90",
        "--pixel-threshold",
        "15",
        "--min-region-pixels",
        "6",
        "--detector-package",
        "model.fmpk",
        "--detector-digest",
        MODEL_PIN,
        "--detector-max-inferences",
        "2",
        "--detector-frames-per-track",
        "2",
    )
    (out / "watch-approach-probe.json").write_bytes(approach_res.stdout)
    approach_watch = json.loads(approach_res.stdout)
    if (
        approach_watch["import_identity"] != import_id
        or approach_watch["foreground_boxes"] <= peak_watch["foreground_boxes"]
        or approach_watch["detector_cascade"]["inferred_segments"] != [14, 15]
        or approach_watch["event_kind"] != "unclassified"
        or approach_watch["event_state"] != "indeterminate"
    ):
        raise RuntimeError("Unexpected diagnostic approach probe result on wildlife import")

    # Project the scripted path into 160x90 camera coordinates via inverse of rig.json imageToGround
    # so visitors can compare where the authored animal walked vs actual foreground/model output.
    g2i = invert_3x3(rig["cameras"]["garden"]["imageToGround"])
    vis_rows = rig["cases"]["wildlife"]["views"]["garden"]["visibility"]
    scripted_timeline = []
    for seg in range(48):
        t = seg / NATIVE_FPS
        gx, gz, in_zone_geom = scripted_pos_at(t)
        u = g2i[0] * gx + g2i[1] * gz + g2i[2]
        v = g2i[3] * gx + g2i[4] * gz + g2i[5]
        w = g2i[6] * gx + g2i[7] * gz + g2i[8]
        vis, in_zone_rig = visibility_at(vis_rows, t)
        scripted_timeline.append(
            {
                "segment": seg,
                "seconds": round(t, 3),
                "groundM": [round(gx, 3), round(gz, 3)],
                "projectedPx": [round(u / w, 1), round(v / w, 1)],
                "visible": vis,
                "inZone": in_zone_rig or in_zone_geom,
            }
        )

    files = {}
    for entry in sorted(out.iterdir()):
        if entry.is_file() and entry.name != "replay.json":
            files[entry.name] = {
                "sha256": sha256_file(entry),
                "bytes": entry.stat().st_size,
            }

    manifest = {
        "schema": "fss.juniper_wildlife_unclassified.v1",
        "site": SITE,
        "sensor": SENSOR,
        "stream": STREAM,
        "nativeFps": NATIVE_FPS,
        "durationSeconds": DURATION_S,
        "dimensions": [160, 90],
        "sourceReferences": {
            "evidenceReport": "public/evidence/wildlife.json",
            "evidenceReportSha256": sha256_file(WILDLIFE_JSON),
            "evidenceMjpeg": "public/evidence/wildlife.mjpeg",
            "evidenceMjpegSha256": sha256_file(WILDLIFE_MJPEG),
            "film": "public/films/wildlife.mp4",
            "filmSha256": sha256_file(WILDLIFE_FILM),
            "rigSha256": sha256_file(RIG_JSON),
        },
        "importIdentity": import_id,
        "importRoot": imp_kv["import_root"],
        "detectorPackage": {
            "modelId": default_watch["detector_cascade"]["model_id"],
            "generation": default_watch["detector_cascade"]["generation"],
            "packageDigest": MODEL_PIN,
            "vocabularySize": 80,
            "containsRaccoonClass": False,
        },
        "sceneLabel": SCENE_LABEL,
        "bestAvailableRecord": {
            "segment": BEST_SEGMENT,
            "seconds": round(BEST_SEGMENT / NATIVE_FPS, 3),
            "still": f"seg-{BEST_SEGMENT}.jpg",
            "reason": "Closest in-zone pause beside the garden bins where lowered-threshold foreground peaks, while canonical watch stays at zero confirmed zone tracks and MOD-YOLOXNANO-001 returns zero detections.",
        },
        "keySegments": list(KEY_SEGMENTS),
        "scriptedTimeline": scripted_timeline,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (out / "replay.json").write_bytes(manifest_bytes)
    os.chmod(out / "replay.json", 0o644)

    print(
        f"Generated wildlife-unclassified exhibit in {out}: "
        f"import={import_id[:20]}..., default(fg=0, tracks=0, cands=0, inf=0), "
        f"peak_probe(fg={peak_watch['foreground_boxes']}, seg={BEST_SEGMENT}, dets=0), "
        f"approach_probe(fg={approach_watch['foreground_boxes']}, segs=14..15, bird no_association), "
        f"files={len(files) + 1}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="New destination directory")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists():
        raise SystemExit(f"Destination already exists: {out}")
    bins = Path(os.environ.get("FSS_BIN_DIR", REPO / "target/debug")).resolve()
    for tool in ("fss-file", "fss-event"):
        if not (bins / tool).is_file():
            raise SystemExit(f"Missing required native binary: {bins / tool}")

    out.mkdir(parents=True, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(prefix="fss-wildlife-unclassified-") as td:
            build(out, Path(td), bins)
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise


if __name__ == "__main__":
    main()
