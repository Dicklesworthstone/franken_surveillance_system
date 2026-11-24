"""Generate the Juniper House printable property contact sheet from native FSS binaries and source films.

For four selectable Juniper House moments across all three property scenarios (doorstep delivery
at +3.00 s and +7.75 s, garden wildlife at +7.25 s, and after-hours driveway arrival at +7.00 s),
imports all three fixed cameras (Porch, Garden, Driveway) from their exact native MJPEG sources
(`public/evidence/*.mjpeg`) via `fss-file import`, extracts each exact native frame via
`fss-file extract` (recording its immutable receipt and SHA-256), extracts the matching crisp
768x432 print thumbnail from the exact corresponding frame (`3 * segment`) of `public/films/*.mp4`,
and verifies every print thumbnail against its native MJPEG frame (mean absolute luma error) and
against the source film SHA-256 and `public/evidence/index.json`.

Run from any directory with FSS_BIN_DIR pointing to `fss-file`.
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

from PIL import Image

REPO = Path(__file__).resolve().parents[2]
WEB = Path(__file__).resolve().parents[1]
PUBLIC = WEB / "public"
EVIDENCE = PUBLIC / "evidence"
FILMS = PUBLIC / "films"

SITE = "site:juniper-demo"
NATIVE_FPS = 4
FILM_FPS = 12
DURATION_S = 12.0

CAMERAS = [
    {
        "id": "porch",
        "label": "Porch",
        "sensor": "sensor:porch",
        "position": [-3.2, 2.47, 3.13],
        "target": [-0.9, 1.0, 6.0],
        "fov": 71,
    },
    {
        "id": "garden",
        "label": "Garden",
        "sensor": "sensor:garden",
        "position": [-5.64, 2.35, -2.25],
        "target": [-7.3, 0.4, 3.2],
        "fov": 75,
    },
    {
        "id": "drive",
        "label": "Driveway",
        "sensor": "sensor:drive",
        "position": [6.58, 2.59, 2.04],
        "target": [3.3, 0.9, 7.0],
        "fov": 70,
    },
]

# Architectural site plan geometry matching website/lib/property.js & website/lib/scenarios.js.
SITE_PLAN = {
    "units": "metres",
    "lot": {"xMin": -10.7, "xMax": 10.7, "zMin": -9.15, "zMax": 9.15},
    "house": {"x": -4.9, "z": -3.9, "width": 7.4, "depth": 5.1},
    "porch": {"x": -3.63, "z": 1.15, "width": 4.7, "depth": 1.8},
    "garage": {"x": 2.14, "z": -3.65, "width": 4.28, "depth": 5.4},
    "driveway": {"x": 2.42, "z": 1.45, "width": 4.25, "depth": 6.2},
    "walkway": {"x": -2.07, "z": 3.83, "width": 1.57, "depth": 3.84},
    "sidewalk": {"x": -10.72, "z": 7.78, "width": 21.45, "depth": 1.23},
    "street": {"x": -10.72, "z": 9.02, "width": 21.45, "depth": 1.50},
    "fence": {
        "north": [[-10.0, -8.0], [10.0, -8.0]],
        "west": [[-10.0, -8.0], [-10.0, 6.0]],
        "east": [[10.0, -8.0], [10.0, 6.0]],
    },
    "zones": {
        "delivery": {"label": "Front porch", "bounds": [-2.9, 0.8, 1.8, 4.3]},
        "wildlife": {"label": "Garden bins", "bounds": [-8.5, -5.4, 0.4, 3.6]},
        "visitor": {"label": "Driveway approach", "bounds": [1.8, 4.7, 3.0, 6.1]},
    },
}

CASES = {
    "delivery": {
        "title": "The doorstep delivery",
        "primary": "porch",
        "localTime": "17:42",
        "sceneLabel": "Courier (authored scene script)",
        "zone": "Front porch",
        "zoneBounds": [-2.9, 0.8, 1.8, 4.3],
        "path": [
            [0.0, 0.0, 9.1],
            [3.0, -0.8, 6.9],
            [7.0, -1.55, 3.0],
            [9.0, -1.55, 3.0],
            [12.0, -0.6, 6.7],
        ],
    },
    "wildlife": {
        "title": "A visitor in the garden",
        "primary": "garden",
        "localTime": "21:16",
        "sceneLabel": "Raccoon (authored scene script)",
        "zone": "Garden bins",
        "zoneBounds": [-8.5, -5.4, 0.4, 3.6],
        "path": [
            [0.0, -8.9, 6.8],
            [3.0, -8.1, 4.6],
            [6.6, -6.8, 1.8],
            [8.7, -6.8, 1.8],
            [12.0, -8.4, 5.5],
        ],
    },
    "visitor": {
        "title": "An after-hours arrival",
        "primary": "drive",
        "localTime": "23:08",
        "sceneLabel": "Unknown visitor (authored scene script)",
        "zone": "Driveway approach",
        "zoneBounds": [1.8, 4.7, 3.0, 6.1],
        "path": [
            [0.0, 7.8, 8.9],
            [3.0, 5.6, 7.7],
            [7.0, 3.15, 5.0],
            [9.0, 2.8, 4.0],
            [12.0, 1.0, 6.9],
        ],
    },
}

MOMENTS = [
    {
        "id": "delivery-porch",
        "caseId": "delivery",
        "label": "Doorstep delivery · +7.75 s (seg 31)",
        "shortLabel": "Delivery +7.75 s",
        "segment": 31,
        "summary": "Courier pauses at the front porch steps; Porch and Driveway frames record the approach while Garden faces the west bins.",
    },
    {
        "id": "delivery-approach",
        "caseId": "delivery",
        "label": "Doorstep delivery · +3.00 s (seg 12)",
        "shortLabel": "Delivery +3.00 s",
        "segment": 12,
        "summary": "Courier walks up the front path from the sidewalk, visible across both Porch and Driveway angles.",
    },
    {
        "id": "wildlife-bins",
        "caseId": "wildlife",
        "label": "Garden wildlife · +7.25 s (seg 29)",
        "shortLabel": "Wildlife +7.25 s",
        "segment": 29,
        "summary": "Best available garden-bin record; native canonical watch keeps zero confirmed zone tracks and unclassified state.",
    },
    {
        "id": "visitor-driveway",
        "caseId": "visitor",
        "label": "After-hours arrival · +7.00 s (seg 28)",
        "shortLabel": "Arrival +7.00 s",
        "segment": 28,
        "summary": "After-hours subject crosses the driveway approach zone under night lighting; intent remains unknown.",
    },
]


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


def subject_at(case_def: dict, sec: float) -> dict:
    pts = case_def["path"]
    a, b = pts[-2], pts[-1]
    for p0, p1 in zip(pts, pts[1:]):
        if sec <= p1[0]:
            a, b = p0, p1
            break
    span = b[0] - a[0]
    frac = 0.0 if span <= 0 else max(0.0, min(1.0, (sec - a[0]) / span))
    x = a[1] + (b[1] - a[1]) * frac
    z = a[2] + (b[2] - a[2]) * frac
    left, right, near, far = case_def["zoneBounds"]
    return {
        "x": round(x, 3),
        "z": round(z, 3),
        "inZone": (left <= x <= right) and (near <= z <= far),
    }


def visibility_at(rows: list[dict], sec: float) -> tuple[bool, bool]:
    vis = False
    in_zone = False
    for r in rows:
        if r["time"] <= sec + 1e-9:
            vis = bool(r["visible"])
            in_zone = bool(r["inZone"])
        else:
            break
    return (vis, in_zone)


def luma_mae(img_a: Path, img_b: Path) -> float:
    a = Image.open(img_a).convert("L").resize((160, 90), Image.Resampling.BILINEAR)
    b = Image.open(img_b).convert("L").resize((160, 90), Image.Resampling.BILINEAR)
    pa = list(a.get_flattened_data()) if hasattr(a, "get_flattened_data") else list(a.getdata())
    pb = list(b.get_flattened_data()) if hasattr(b, "get_flattened_data") else list(b.getdata())
    return sum(abs(x - y) for x, y in zip(pa, pb)) / len(pa)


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

    rig = json.loads((FILMS / "rig.json").read_text(encoding="utf-8"))
    ev_index = json.loads((EVIDENCE / "index.json").read_text(encoding="utf-8"))

    # Import every needed (case, camera) MJPEG stream once into the deployment.
    imported: dict[tuple[str, str], dict] = {}
    needed_cases = sorted({m["caseId"] for m in MOMENTS})
    for case_id in needed_cases:
        for cam in CAMERAS:
            cam_id = cam["id"]
            asset = rig["cases"][case_id]["views"][cam_id]["asset"]
            mjpeg_src = EVIDENCE / f"{asset}.mjpeg"
            film_src = FILMS / f"{asset}.mp4"
            local_mjpeg = f"{case_id}-{cam_id}.mjpeg"
            shutil.copyfile(mjpeg_src, work / local_mjpeg)

            imp = run_cmd(
                bins / "fss-file",
                "import",
                "--root",
                "deployment",
                "--site",
                SITE,
                "--input",
                local_mjpeg,
                "--sensor",
                cam["sensor"],
                "--stream",
                f"stream:{case_id}-{cam_id}",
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
            kv = parse_kv(imp.stdout.decode("utf-8"))
            expected_view = ev_index[case_id]["views"][cam_id]
            if kv["import_identity"] != expected_view["importId"]:
                raise RuntimeError(
                    f"{case_id}/{cam_id} import_identity drift: {kv['import_identity']} != {expected_view['importId']}"
                )
            mjpeg_sha = sha256_file(mjpeg_src)
            film_sha = sha256_file(film_src)
            if f"sha256:{mjpeg_sha}" != expected_view["inputDigest"]:
                raise RuntimeError(f"{case_id}/{cam_id} MJPEG digest mismatch vs evidence/index.json")
            if f"sha256:{film_sha}" != expected_view["filmDigest"]:
                raise RuntimeError(f"{case_id}/{cam_id} film digest mismatch vs evidence/index.json")

            imported[(case_id, cam_id)] = {
                "asset": asset,
                "mjpegPath": mjpeg_src,
                "mjpegSha256": mjpeg_sha,
                "mjpegBytes": mjpeg_src.stat().st_size,
                "filmPath": film_src,
                "filmSha256": film_sha,
                "filmBytes": film_src.stat().st_size,
                "importIdentity": kv["import_identity"],
                "importRoot": kv["import_root"],
                "manifestDigest": kv["manifest_digest"],
                "candidates": expected_view["candidates"],
            }

    moment_records = []
    for m in MOMENTS:
        case_id = m["caseId"]
        seg = m["segment"]
        film_frame = seg * (FILM_FPS // NATIVE_FPS)
        sec = seg / NATIVE_FPS
        case_def = CASES[case_id]
        subj = subject_at(case_def, sec)

        cam_entries = []
        for cam in CAMERAS:
            cam_id = cam["id"]
            info = imported[(case_id, cam_id)]
            native_name = f"{m['id']}-{cam_id}-native.jpg"
            print_name = f"{m['id']}-{cam_id}-print.jpg"
            extract_name = f"{m['id']}-{cam_id}-extract.txt"

            native_tmp = work / native_name
            ext = run_cmd(
                bins / "fss-file",
                "extract",
                "--root",
                "deployment",
                "--site",
                SITE,
                "--import-id",
                info["importIdentity"],
                "--segment",
                str(seg),
                "--output",
                native_name,
            )
            (out / extract_name).write_bytes(ext.stdout)
            os.chmod(out / extract_name, 0o644)
            ext_kv = parse_kv(ext.stdout.decode("utf-8"))
            native_bytes = native_tmp.read_bytes()
            native_sha = sha256_bytes(native_bytes)
            if ext_kv["extracted_sha256"] != f"sha256:{native_sha}":
                raise RuntimeError(f"fss-file extract digest mismatch for {native_name}")

            # Verify exact byte identity against raw frame N inside source MJPEG.
            src_frames = split_mjpeg_frames(info["mjpegPath"].read_bytes())
            if len(src_frames) != 48 or src_frames[seg] != native_bytes:
                raise RuntimeError(f"{native_name} does not match frame {seg} of {info['asset']}.mjpeg")

            (out / native_name).write_bytes(native_bytes)
            os.chmod(out / native_name, 0o644)

            # Extract exact matching 768x432 print frame from source MP4 at film frame 3 * seg.
            print_path = out / print_name
            run_cmd(
                "ffmpeg",
                "-v",
                "error",
                "-y",
                "-i",
                str(info["filmPath"]),
                "-vf",
                f"select=eq(n\\,{film_frame})",
                "-vframes",
                "1",
                "-q:v",
                "3",
                str(print_path),
            )
            os.chmod(print_path, 0o644)
            mae = luma_mae(print_path, out / native_name)
            if mae > 8.0:
                raise RuntimeError(
                    f"Print thumbnail {print_name} diverged from native extract {native_name}: MAE={mae:.2f}"
                )

            vis, in_zone_rig = visibility_at(
                rig["cases"][case_id]["views"][cam_id]["visibility"], sec
            )
            cam_entries.append(
                {
                    "cameraId": cam_id,
                    "label": cam["label"],
                    "sensor": cam["sensor"],
                    "asset": info["asset"],
                    "nativeSegment": seg,
                    "filmFrame": film_frame,
                    "nativeWidth": 160,
                    "nativeHeight": 90,
                    "printWidth": 768,
                    "printHeight": 432,
                    "visibleInScript": vis,
                    "subjectInZone": in_zone_rig or subj["inZone"],
                    "singleCameraCandidates": info["candidates"],
                    "importIdentity": info["importIdentity"],
                    "importRoot": info["importRoot"],
                    "manifestDigest": info["manifestDigest"],
                    "mjpegSha256": info["mjpegSha256"],
                    "mjpegBytes": info["mjpegBytes"],
                    "filmSha256": info["filmSha256"],
                    "filmBytes": info["filmBytes"],
                    "nativeFile": native_name,
                    "nativeSha256": native_sha,
                    "printFile": print_name,
                    "printSha256": sha256_file(print_path),
                    "extractReceipt": extract_name,
                    "sourceCheckLumaMae": round(mae, 3),
                }
            )

        moment_records.append(
            {
                "id": m["id"],
                "caseId": case_id,
                "caseTitle": case_def["title"],
                "label": m["label"],
                "shortLabel": m["shortLabel"],
                "summary": m["summary"],
                "localTime": case_def["localTime"],
                "sceneLabel": case_def["sceneLabel"],
                "zone": case_def["zone"],
                "zoneBounds": case_def["zoneBounds"],
                "seconds": round(sec, 3),
                "nativeSegment": seg,
                "nativeFrameCount": 48,
                "filmFrame": film_frame,
                "filmFrameCount": 144,
                "subject": subj,
                "path": case_def["path"],
                "cameras": cam_entries,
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
        "schema": "fss.juniper_contact_sheet.v1",
        "site": SITE,
        "nativeFps": NATIVE_FPS,
        "filmFps": FILM_FPS,
        "durationSeconds": DURATION_S,
        "sourceReferences": {
            "rigSha256": sha256_file(FILMS / "rig.json"),
            "evidenceIndexSha256": sha256_file(EVIDENCE / "index.json"),
        },
        "sitePlan": SITE_PLAN,
        "cameras": CAMERAS,
        "moments": moment_records,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (out / "replay.json").write_bytes(manifest_bytes)
    os.chmod(out / "replay.json", 0o644)

    max_mae = max(c["sourceCheckLumaMae"] for m in moment_records for c in m["cameras"])
    print(
        f"Generated contact-sheet exhibit in {out}: "
        f"{len(moment_records)} moments x 3 cameras = {len(moment_records)*3} verified plates, "
        f"max print-vs-native MAE={max_mae:.3f}, total files={len(files)+1}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="New destination directory")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists():
        raise SystemExit(f"Destination already exists: {out}")
    bins = Path(os.environ.get("FSS_BIN_DIR", REPO / "target/debug")).resolve()
    if not (bins / "fss-file").is_file():
        raise SystemExit(f"Missing required native binary: {bins / 'fss-file'}")

    out.mkdir(parents=True, exist_ok=False)
    try:
        with tempfile.TemporaryDirectory(prefix="fss-contact-sheet-") as td:
            build(out, Path(td), bins)
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise


if __name__ == "__main__":
    main()
