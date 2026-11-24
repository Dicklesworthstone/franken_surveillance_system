"""Generate the Juniper House 'Compare two performances of the same pass' exhibit from native FSS binaries.

Independently imports the retained earlier garden take (`public/court/earlier/garden.mjpeg`) and
the improved arm-animation garden take (`public/court/garden.mjpeg`) into two separate deployments
using identical garden camera geometry (`site:juniper-demo`, `sensor:garden`, `stream:court-garden`),
verifies exact `import_identity`, `plan_digest`, and `analysis_digest` parity with the retained
court watch reports (`earlier/garden.json` and `court/garden.json`), extracts exact native segment 4
(`1.00 s`) and segment 7 (`1.75 s`) JPEG plates via `fss-file extract`, preserves `current`'s
retained requested-frame inspection at `1.00 s` (`garden-inspection.json`), and runs an explicit
extended-cascade `fss-event watch --detector-frames-per-track 2` on `current` to obtain genuine
pure-Rust `MOD-YOLOXNANO-001` detections at `1.75 s` (`seg 7`) without ever transferring a label
or box across takes.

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
COURT = PUBLIC / "court"
EARLIER = COURT / "earlier"
MODEL_SRC = REPO / "models/yolox-nano/yolox_nano.fmpk"
MODEL_PIN = "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74"

SITE = "site:juniper-demo"
SENSOR = "sensor:garden"
STREAM = "stream:court-garden"
NATIVE_FPS = 4
FILM_FPS = 24
DURATION_S = 4.0
COMPARE_SEGMENTS = (4, 7)  # 1.00 s and 1.75 s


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
    shutil.copyfile(MODEL_SRC, work / "model.fmpk")

    earlier_orig_src = json.loads((EARLIER / "source.json").read_text(encoding="utf-8"))
    earlier_orig_watch = json.loads((EARLIER / "garden.json").read_text(encoding="utf-8"))
    current_orig_analysis = json.loads((COURT / "analysis.json").read_text(encoding="utf-8"))
    current_orig_watch = json.loads((COURT / "garden.json").read_text(encoding="utf-8"))
    current_orig_insp = json.loads((COURT / "garden-inspection.json").read_text(encoding="utf-8"))
    capture = json.loads((COURT / "capture.json").read_text(encoding="utf-8"))

    takes_meta = {}
    for take_id, title, src_dir, expected_watch in [
        ("earlier", "Earlier arm and torso animation", EARLIER, earlier_orig_watch),
        ("current", "Improved arm and torso animation", COURT, current_orig_watch),
    ]:
        mjpeg_src = src_dir / "garden.mjpeg"
        film_src = src_dir / "garden.mp4"
        mjpeg_bytes = mjpeg_src.read_bytes()
        film_bytes = film_src.read_bytes()

        # Copy immutable media files into exhibit directory under public/watch/compare-takes/
        (out / f"{take_id}-garden.mjpeg").write_bytes(mjpeg_bytes)
        (out / f"{take_id}-garden.mp4").write_bytes(film_bytes)
        os.chmod(out / f"{take_id}-garden.mjpeg", 0o644)
        os.chmod(out / f"{take_id}-garden.mp4", 0o644)

        local_mjpeg = f"{take_id}-garden.mjpeg"
        shutil.copyfile(mjpeg_src, work / local_mjpeg)
        root_name = f"deployment-{take_id}"

        imp_res = run_cmd(
            bins / "fss-file",
            "import",
            "--root",
            root_name,
            "--site",
            SITE,
            "--input",
            local_mjpeg,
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
        (out / f"{take_id}-import.txt").write_bytes(imp_res.stdout)
        os.chmod(out / f"{take_id}-import.txt", 0o644)
        imp_kv = parse_kv(imp_res.stdout.decode("utf-8"))
        import_id = imp_kv["import_identity"]

        if import_id != expected_watch["import_identity"]:
            raise RuntimeError(
                f"{take_id} import_identity drift: {import_id} != {expected_watch['import_identity']}"
            )

        # Canonical default motion-triggered watch report (max-inferences=2, frames-per-track=1)
        watch_res = run_cmd(
            bins / "fss-event",
            "watch",
            "--root",
            root_name,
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
        (out / f"{take_id}-watch.json").write_bytes(watch_res.stdout)
        os.chmod(out / f"{take_id}-watch.json", 0o644)
        watch_obj = json.loads(watch_res.stdout)
        if (
            watch_obj["plan_digest"] != expected_watch["plan_digest"]
            or watch_obj["analysis_digest"] != expected_watch["analysis_digest"]
            or watch_obj["detector_cascade"]["inferred_segments"]
            != expected_watch["detector_cascade"]["inferred_segments"]
        ):
            raise RuntimeError(f"{take_id} canonical watch drifted from retained court report")

        # Extract exact native frames at 1.00 s (seg 4) and 1.75 s (seg 7) via fss-file extract
        # and also extract crisp 896x504 film stills from exact film frames 24 and 42!
        raw_frames = split_mjpeg_frames(mjpeg_bytes)
        if len(raw_frames) != 16:
            raise RuntimeError(f"Expected 16 MJPEG frames in {take_id}, got {len(raw_frames)}")

        seg_files = {}
        for seg in COMPARE_SEGMENTS:
            native_name = f"{take_id}-seg-{seg}.jpg"
            extract_name = f"{take_id}-seg-{seg}-extract.txt"
            film_still_name = f"{take_id}-film-seg-{seg}.jpg"
            film_frame = seg * (FILM_FPS // NATIVE_FPS)

            ext_res = run_cmd(
                bins / "fss-file",
                "extract",
                "--root",
                root_name,
                "--site",
                SITE,
                "--import-id",
                import_id,
                "--segment",
                str(seg),
                "--output",
                native_name,
            )
            (out / extract_name).write_bytes(ext_res.stdout)
            os.chmod(out / extract_name, 0o644)
            ext_bytes = (work / native_name).read_bytes()
            if ext_bytes != raw_frames[seg]:
                raise RuntimeError(f"{native_name} mismatch against {take_id} MJPEG frame {seg}")
            (out / native_name).write_bytes(ext_bytes)
            os.chmod(out / native_name, 0o644)

            # Verify exact byte equality with retained earlier/frame.jpg (seg 7) and garden-sample.jpg (seg 4)
            if take_id == "earlier" and seg == 7:
                if ext_bytes != (EARLIER / "frame.jpg").read_bytes():
                    raise RuntimeError("earlier-seg-7.jpg differs from retained public/court/earlier/frame.jpg")
            if take_id == "current" and seg == 4:
                if ext_bytes != (COURT / "garden-sample.jpg").read_bytes():
                    raise RuntimeError("current-seg-4.jpg differs from retained public/court/garden-sample.jpg")

            # Extract crisp 896x504 still at exact matching film frame (24 for 1.00 s, 42 for 1.75 s)
            run_cmd(
                "ffmpeg",
                "-v",
                "error",
                "-y",
                "-i",
                str(film_src),
                "-vf",
                f"select=eq(n\\,{film_frame})",
                "-vframes",
                "1",
                "-q:v",
                "3",
                str(out / film_still_name),
            )
            os.chmod(out / film_still_name, 0o644)

            seg_files[str(seg)] = {
                "segment": seg,
                "seconds": round(seg / NATIVE_FPS, 3),
                "filmFrame": film_frame,
                "nativeFile": native_name,
                "nativeSha256": sha256_bytes(ext_bytes),
                "extractReceipt": extract_name,
                "filmStillFile": film_still_name,
                "filmStillSha256": sha256_file(out / film_still_name),
            }

        extra_reports = {}
        if take_id == "current":
            # 1. Retain verified requested-frame inspection at 1.00 s (seg 4) bound to current importId.
            insp_bytes = (COURT / "garden-inspection.json").read_bytes()
            if current_orig_insp["source_import"] != import_id:
                raise RuntimeError("garden-inspection.json source_import disagrees with current import_identity")
            (out / "current-inspection-seg4.json").write_bytes(insp_bytes)
            os.chmod(out / "current-inspection-seg4.json", 0o644)
            extra_reports["requestedSeg4"] = "current-inspection-seg4.json"

            # 2. Run extended-cascade native watch (frames-per-track=2, max-inferences=2) on current import
            #    to obtain genuine pure-Rust MOD-YOLOXNANO-001 detections on seg 7 (1.75 s)!
            seg7_res = run_cmd(
                bins / "fss-event",
                "watch",
                "--root",
                root_name,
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
                "--detector-frames-per-track",
                "2",
            )
            (out / "current-watch-seg7.json").write_bytes(seg7_res.stdout)
            os.chmod(out / "current-watch-seg7.json", 0o644)
            seg7_obj = json.loads(seg7_res.stdout)
            if 7 not in seg7_obj["detector_cascade"]["inferred_segments"]:
                raise RuntimeError("current extended watch did not evaluate segment 7 (1.75 s)")
            extra_reports["extendedSeg7"] = "current-watch-seg7.json"

        takes_meta[take_id] = {
            "id": take_id,
            "title": title,
            "importIdentity": import_id,
            "importRoot": imp_kv["import_root"],
            "importReceipt": f"{take_id}-import.txt",
            "watchReport": f"{take_id}-watch.json",
            "mjpegFile": f"{take_id}-garden.mjpeg",
            "mjpegSha256": sha256_bytes(mjpeg_bytes),
            "filmFile": f"{take_id}-garden.mp4",
            "filmSha256": sha256_bytes(film_bytes),
            "frames": 16,
            "segments": seg_files,
            "extraReports": extra_reports,
        }

    assert takes_meta["earlier"]["importIdentity"] != takes_meta["current"]["importIdentity"]

    files = {}
    for entry in sorted(out.iterdir()):
        if entry.is_file() and entry.name != "replay.json":
            files[entry.name] = {
                "sha256": sha256_file(entry),
                "bytes": entry.stat().st_size,
            }

    manifest = {
        "schema": "fss.juniper_compare_takes.v1",
        "site": SITE,
        "sensor": SENSOR,
        "stream": STREAM,
        "cameraPose": {
            "name": "Garden",
            "identicalAcrossTakes": True,
            "parameters": capture["parameters"],
            "sceneObjects": earlier_orig_src["sceneObjects"],
        },
        "nativeFps": NATIVE_FPS,
        "filmFps": FILM_FPS,
        "durationSeconds": DURATION_S,
        "nativeDimensions": [160, 90],
        "filmDimensions": [896, 504],
        "defaultStopSeconds": 1.75,
        "defaultStopSegment": 7,
        "compareSegments": list(COMPARE_SEGMENTS),
        "detectorPackage": {
            "modelId": "MOD-YOLOXNANO-001",
            "generation": current_orig_insp["generation"],
            "packageDigest": MODEL_PIN,
        },
        "sourceReferences": {
            "earlierSourceSha256": sha256_file(EARLIER / "source.json"),
            "courtAnalysisSha256": sha256_file(COURT / "analysis.json"),
            "earlierWatchSha256": sha256_file(EARLIER / "garden.json"),
            "currentWatchSha256": sha256_file(COURT / "garden.json"),
            "currentInspectionSha256": sha256_file(COURT / "garden-inspection.json"),
            "currentAnalysisGardenImportId": current_orig_analysis["views"]["garden"]["importId"],
        },
        "takes": takes_meta,
        "files": files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (out / "replay.json").write_bytes(manifest_bytes)
    os.chmod(out / "replay.json", 0o644)

    print(
        f"Generated compare-takes exhibit in {out}: "
        f"earlier={takes_meta['earlier']['importIdentity'][:20]}... (seg7 bicycle proposal), "
        f"current={takes_meta['current']['importIdentity'][:20]}... (seg4 requested + seg7 extended, 0 bicycle), "
        f"files={len(files)+1}"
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
        with tempfile.TemporaryDirectory(prefix="fss-compare-takes-") as td:
            build(out, Path(td), bins)
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise


if __name__ == "__main__":
    main()
