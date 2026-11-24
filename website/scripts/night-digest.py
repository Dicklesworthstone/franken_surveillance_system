"""Produce the unified three-encounter Juniper House morning digest from native FSS binaries.

Imports all three Juniper House night encounters (after-hours porch, porch delivery with
the 2-second dropout from `delivery-dropout/dropout.mkv`, and garden wildlife) into ONE
deployment, runs native watch/coverage/export-movie/orient, validates every emitted JSON
envelope and payload against Draft 2020-12 schemas, and seals `replay.json`.

Run from any directory with FSS_BIN_DIR pointing to `fss`, `fss-file`, and `fss-event`.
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
PUBLIC = Path(__file__).resolve().parents[1] / "public"
INTRUSION = PUBLIC / "watch/intrusion"
DROPOUT = PUBLIC / "watch/delivery-dropout"
NIGHT_MEDIA = PUBLIC / "night-media"
SCHEMAS = REPO / "schemas"
VALIDATOR = REPO / "scripts/json_instance_validate.py"

SITE = "site:juniper-house"
FPS = 8
AFTER_HOURS_STILL_S = 7.0
DROPOUT_BEFORE_STILL_S = 2.875
DROPOUT_GAP_START_S = 3.0
DROPOUT_GAP_END_S = 5.0
WILDLIFE_STILL_S = 1.25


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def extract_raw_payload(stdout_text: str) -> str:
    marker = ',"payload":'
    end_marker = ',"payloadDigest":'
    start = stdout_text.find(marker)
    end = stdout_text.rfind(end_marker)
    if start < 0 or end < 0 or end <= start + len(marker):
        raise ValueError("Could not locate verbatim payload slice in envelope")
    return stdout_text[start + len(marker) : end]


def validate_schema(schema_name: str, instance_text: str, scratch: Path, label: str) -> None:
    target = scratch / f"validate-{label}.json"
    target.write_text(instance_text, encoding="utf-8")
    try:
        res = subprocess.run(
            ["python3", "-B", str(VALIDATOR), str(SCHEMAS / schema_name), str(target)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"{label} failed schemas/{schema_name}: {res.stderr}{res.stdout}"
            )
    finally:
        target.unlink(missing_ok=True)


def validate_envelope(
    stdout_text: str,
    payload_schema: str | None,
    scratch: Path,
    label: str,
) -> dict:
    trimmed = stdout_text.strip()
    validate_schema("agent_response_envelope.v1.json", trimmed, scratch, f"{label}-env")
    raw_payload = extract_raw_payload(trimmed)
    if raw_payload != "null" and payload_schema is not None:
        validate_schema(payload_schema, raw_payload, scratch, f"{label}-payload")
    env = json.loads(trimmed)
    expected_digest = "sha256:" + sha256_bytes(raw_payload.encode("utf-8"))
    if env["payloadDigest"] != expected_digest:
        raise ValueError(f"{label}: payloadDigest mismatch")
    return env


def parse_kv(data: bytes) -> dict[str, str]:
    return dict(
        line.split("=", 1) for line in data.decode("utf-8").splitlines() if "=" in line
    )


def build(out: Path, work: Path, bins: Path) -> None:
    def run_cmd(*args: object, allow_failure: bool = False) -> subprocess.CompletedProcess[bytes]:
        res = subprocess.run(
            [str(a) for a in args],
            cwd=work,
            capture_output=True,
        )
        if not allow_failure and res.returncode != 0:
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
    capture_path = NIGHT_MEDIA / "capture.json"
    capture = json.loads(capture_path.read_bytes())
    dropout_manifest = json.loads((DROPOUT / "replay.json").read_bytes())

    ah_source = NIGHT_MEDIA / "after-hours-porch.mp4"
    wl_source = NIGHT_MEDIA / "wildlife-garden.mp4"
    dropout_mkv = DROPOUT / "dropout.mkv"

    ah_cap, = [c for c in capture["captures"] if (c["caseId"], c["camera"]) == ("after-hours", "porch")]
    wl_cap, = [c for c in capture["captures"] if (c["caseId"], c["camera"]) == ("wildlife", "garden")]
    if ah_cap["videoSha256"] != sha256_file(ah_source):
        raise ValueError("after-hours-porch.mp4 digest differs from capture.json")
    if wl_cap["videoSha256"] != sha256_file(wl_source):
        raise ValueError("wildlife-garden.mp4 digest differs from capture.json")
    if dropout_manifest["files"]["dropout.mkv"] != sha256_file(dropout_mkv):
        raise ValueError("dropout.mkv digest differs from delivery-dropout manifest")
    if dropout_manifest["model"] != scene["source_blend_sha256"]:
        raise ValueError("delivery-dropout house blend differs from intrusion scene")

    # Author 8 fps all-intra bitexact MP4s for after-hours and wildlife (matching
    # delivery-dropout.py's every-3rd-frame sampling) so both browser <video> seeking and
    # native pure-Rust fss-file / fss-event decoding work without B-frame reordering.
    for out_name, src in [("after-hours.mp4", ah_source), ("wildlife.mp4", wl_source)]:
        dest_mp4 = out / out_name
        run_cmd(
            "ffmpeg",
            "-v",
            "error",
            "-n",
            "-i",
            src,
            "-vf",
            "select=not(mod(n\\,3)),setpts=N/(8*TB),scale=640:360",
            "-r",
            str(FPS),
            "-c:v",
            "libx264",
            "-preset",
            "fast",
            "-crf",
            "24",
            "-g",
            "1",
            "-bf",
            "0",
            "-pix_fmt",
            "yuv420p",
            "-threads",
            "1",
            "-movflags",
            "+faststart",
            "-fflags",
            "+bitexact",
            "-flags:v",
            "+bitexact",
            "-map_metadata",
            "-1",
            dest_mp4,
        )
        shutil.copyfile(dest_mp4, work / out_name)

    shutil.copyfile(dropout_mkv, work / "dropout.mkv")
    rel_root = Path("deployment")
    scratch = work / "schema-scratch"
    scratch.mkdir()

    # 1. Encounter 1: After-hours porch approach (02:14, source still at +7.000 s).
    ah_imp_bytes = save_ok(
        "after-hours-import.txt",
        "fss-file",
        "import",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--input",
        "after-hours.mp4",
        "--sensor",
        "sensor:porch",
        "--stream",
        "stream:after-hours",
        "--media-format",
        "mp4avc",
        "--receive-time-ns",
        "110000000000",
        "--capture-start-ns",
        "100000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        str(FPS),
    )
    ah_imp = parse_kv(ah_imp_bytes)
    ah_id = ah_imp["import_identity"]

    ah_watch_args = [
        "watch",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        ah_id,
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
        "0",
        "--segment-count",
        "64",
    ]
    ah_preview = json.loads(run_cmd(bins / "fss-event", *ah_watch_args).stdout.decode("utf-8"))
    if not ah_preview.get("candidates"):
        raise ValueError("Expected motion candidate in after-hours.mp4")
    ah_watch_bytes = save_ok(
        "after-hours-watch.json",
        "fss-event",
        *ah_watch_args,
        "--approve",
        ah_preview["candidates"][0]["proposal_digest"],
    )
    ah_watch = json.loads(ah_watch_bytes.decode("utf-8"))
    ah_event_id = ah_watch["candidates"][0]["event_id"]

    ah_still = out / "after-hours-still.jpg"
    ah_export_bytes = save_ok(
        "after-hours-still.txt",
        "fss-file",
        "export-movie",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        ah_id,
        "--start-movie-tick",
        "7000",
        "--end-movie-tick",
        "7125",
        "--interpretation",
        "ycbcr",
        "--output",
        str(ah_still),
        "--output-format",
        "mjpeg",
    )
    os.chmod(ah_still, 0o644)
    ah_export = parse_kv(ah_export_bytes)
    if ah_export.get("mjpeg_sha256") != "sha256:" + sha256_file(ah_still):
        raise ValueError("after-hours-still.jpg digest mismatch")

    # 2. Encounter 2: Porch delivery with the real 2.0-second dropout (+3.000 s .. +5.000 s).
    do_imp_bytes = save_ok(
        "delivery-dropout-import.txt",
        "fss-file",
        "import",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--input",
        "dropout.mkv",
        "--sensor",
        "sensor:porch",
        "--stream",
        "stream:delivery-dropout",
        "--media-format",
        "mkvavc",
        "--receive-time-ns",
        "210000000000",
        "--capture-start-ns",
        "200000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        str(FPS),
    )
    do_imp = parse_kv(do_imp_bytes)
    do_id = do_imp["import_identity"]

    save_ok(
        "delivery-dropout-movie.txt",
        "fss-file",
        "select-movie",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        do_id,
        "--start-movie-tick",
        "0",
        "--end-movie-tick",
        "8000000000",
    )

    do_watch_args = [
        "watch",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        do_id,
        "--interpretation",
        "ycbcr",
        "--zone",
        "porch:0,0,640,360",
        "--first-segment",
        "0",
        "--segment-count",
        do_imp["segment_count"],
    ]
    do_preview = json.loads(run_cmd(bins / "fss-event", *do_watch_args).stdout.decode("utf-8"))
    do_watch_bytes = save_ok(
        "delivery-dropout-watch.json",
        "fss-event",
        *do_watch_args,
        "--retain-coverage",
        do_preview["coverage"]["approval_digest"],
    )
    do_watch = json.loads(do_watch_bytes.decode("utf-8"))

    do_still = out / "delivery-before-gap.jpg"
    do_export_bytes = save_ok(
        "delivery-before-gap.txt",
        "fss-file",
        "export-movie",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        do_id,
        "--start-movie-tick",
        "2875000000",
        "--end-movie-tick",
        "3000000000",
        "--interpretation",
        "ycbcr",
        "--output",
        str(do_still),
        "--output-format",
        "mjpeg",
    )
    os.chmod(do_still, 0o644)
    do_export = parse_kv(do_export_bytes)
    if do_export.get("mjpeg_sha256") != "sha256:" + sha256_file(do_still):
        raise ValueError("delivery-before-gap.jpg digest mismatch")

    # 3. Encounter 3: Unclassified garden wildlife motion (04:18, source still at +1.250 s).
    wl_imp_bytes = save_ok(
        "wildlife-import.txt",
        "fss-file",
        "import",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--input",
        "wildlife.mp4",
        "--sensor",
        "sensor:garden",
        "--stream",
        "stream:wildlife",
        "--media-format",
        "mp4avc",
        "--receive-time-ns",
        "310000000000",
        "--capture-start-ns",
        "300000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        str(FPS),
    )
    wl_imp = parse_kv(wl_imp_bytes)
    wl_id = wl_imp["import_identity"]

    wl_watch_args = [
        "watch",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        wl_id,
        "--interpretation",
        "ycbcr",
        "--zone",
        "garden:0,0,640,360",
        "--pixel-threshold",
        "12",
        "--threshold-sigma",
        "2",
        "--min-region-pixels",
        "100",
        "--confirmation-hits",
        "2",
        "--first-segment",
        "0",
        "--segment-count",
        "64",
    ]
    wl_preview = json.loads(run_cmd(bins / "fss-event", *wl_watch_args).stdout.decode("utf-8"))
    if not wl_preview.get("candidates"):
        raise ValueError("Expected motion candidate in wildlife.mp4")
    wl_watch_bytes = save_ok(
        "wildlife-watch.json",
        "fss-event",
        *wl_watch_args,
        "--approve",
        wl_preview["candidates"][0]["proposal_digest"],
    )
    wl_watch = json.loads(wl_watch_bytes.decode("utf-8"))
    wl_event_id = wl_watch["candidates"][0]["event_id"]

    wl_still = out / "wildlife-still.jpg"
    wl_export_bytes = save_ok(
        "wildlife-still.txt",
        "fss-file",
        "export-movie",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        wl_id,
        "--start-movie-tick",
        "1250",
        "--end-movie-tick",
        "1375",
        "--interpretation",
        "ycbcr",
        "--output",
        str(wl_still),
        "--output-format",
        "mjpeg",
    )
    os.chmod(wl_still, 0o644)
    wl_export = parse_kv(wl_export_bytes)
    if wl_export.get("mjpeg_sha256") != "sha256:" + sha256_file(wl_still):
        raise ValueError("wildlife-still.jpg digest mismatch")

    # 4. Unified morning orientation (brief succeeds; pulse refuses rather than dropping debt).
    pulse_res = run_cmd(
        bins / "fss",
        "orient",
        "--json",
        "--root",
        rel_root,
        "--view",
        "pulse",
        allow_failure=True,
    )
    if pulse_res.returncode != 5:
        raise ValueError(f"Expected pulse refusal (exit 5), got {pulse_res.returncode}")
    (out / "morning-pulse-refused.json").write_bytes(pulse_res.stdout)
    validate_envelope(pulse_res.stdout.decode("utf-8"), None, scratch, "morning-pulse-refused")

    brief_bytes = save_ok(
        "morning-brief.json",
        "fss",
        "orient",
        "--json",
        "--root",
        rel_root,
        "--view",
        "brief",
    )
    brief_env = validate_envelope(
        brief_bytes.decode("utf-8"),
        "situation_capsule.v1.json",
        scratch,
        "morning-brief",
    )

    doc_res = run_cmd(
        bins / "fss",
        "doctor",
        "--json",
        "--root",
        rel_root,
        allow_failure=True,
    )
    if doc_res.returncode not in (0, 3):
        raise RuntimeError(
            f"fss doctor failed unexpectedly ({doc_res.returncode}): {doc_res.stderr.decode(errors='replace')}"
        )
    (out / "morning-doctor.json").write_bytes(doc_res.stdout)
    doc = json.loads(doc_res.stdout.decode("utf-8"))
    if doc.get("verdict") not in ("healthy", "attention_required"):
        raise ValueError(f"Unexpected morning doctor verdict: {doc.get('verdict')}")
    for check in doc.get("checks", []):
        if check["id"] != "objects.unreferenced" and check["status"] != "clean":
            raise ValueError(f"Unexpected non-clean doctor check {check['id']}: {check['status']}")

    # Confirm zero local machine paths leak into any JSON or text artifact.
    forbidden = [str(work), "/data/", "/home/", "/tmp/"]
    for artifact in sorted(out.iterdir()):
        if artifact.suffix in {".json", ".txt"}:
            body = artifact.read_text(encoding="utf-8")
            for needle in forbidden:
                if needle in body:
                    raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")

    raw_video_bytes = (
        (out / "after-hours.mp4").stat().st_size
        + dropout_mkv.stat().st_size
        + (out / "wildlife.mp4").stat().st_size
    )
    stills_bytes = ah_still.stat().st_size + do_still.stat().st_size + wl_still.stat().st_size
    digest_review_bytes = len(brief_bytes) + stills_bytes

    manifest = {
        "schema": "fss.website.night_digest.v1",
        "site": SITE,
        "fps": FPS,
        "sceneSha256": sha256_file(scene_path),
        "model": scene["source_blend_sha256"],
        "captureSha256": sha256_file(capture_path),
        "dropoutReplaySha256": sha256_file(DROPOUT / "replay.json"),
        "dropoutMovieSha256": sha256_file(dropout_mkv),
        "dropoutMovieBytes": dropout_mkv.stat().st_size,
        "afterHoursSourceSha256": ah_cap["videoSha256"],
        "wildlifeSourceSha256": wl_cap["videoSha256"],
        "morningAnchor": brief_env["payload"]["anchor"],
        "encounters": {
            "afterHours": {
                "eventId": ah_event_id,
                "importIdentity": ah_id,
                "importSequence": int(ah_imp["authority_sequence"]),
                "watchSequence": int(ah_watch["authority_sequence"]),
                "stillSeconds": AFTER_HOURS_STILL_S,
            },
            "deliveryDropout": {
                "importIdentity": do_id,
                "importSequence": int(do_imp["authority_sequence"]),
                "watchSequence": int(do_watch["authority_sequence"]),
                "stillSeconds": DROPOUT_BEFORE_STILL_S,
                "gapStartSeconds": DROPOUT_GAP_START_S,
                "gapEndSeconds": DROPOUT_GAP_END_S,
            },
            "wildlife": {
                "eventId": wl_event_id,
                "importIdentity": wl_id,
                "importSequence": int(wl_imp["authority_sequence"]),
                "watchSequence": int(wl_watch["authority_sequence"]),
                "stillSeconds": WILDLIFE_STILL_S,
            },
        },
        "reviewBytes": {
            "morningBriefBytes": len(brief_bytes),
            "verifiedStillsBytes": stills_bytes,
            "digestWithStillsBytes": digest_review_bytes,
            "nativeLedgerReadBytes": brief_env["budgets"]["consumed"]["bytes"],
            "rawThreeEncountersVideoBytes": raw_video_bytes,
        },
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
        subprocess.run(
            [
                "node",
                str(Path(__file__).with_name("check-night-digest.mjs")),
                str(stage),
                str(DROPOUT),
                str(INTRUSION),
            ],
            check=True,
        )
        stage.rename(dest)
