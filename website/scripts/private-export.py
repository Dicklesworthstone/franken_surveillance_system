"""Produce the native privacy-masked porch evidence export for the Juniper House exhibit.

Runs `fss-file import`, unmasked `fss-file export-movie` (before policy), `fss-event privacy-mask
declare` + `show`, masked `fss-file export-movie` (both exact PGM and preview JPEG), raw
`fss-file extract` refusal (`ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001`), and `fss orient`
receiving-agent permission projection. Validates JSON envelopes against Draft 2020-12 schemas
and performs pixel-level and embedded-handle audits on the exported bytes before sealing `replay.json`.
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
SCHEMAS = REPO / "schemas"
VALIDATOR = REPO / "scripts/json_instance_validate.py"

SITE = "site:juniper-house"
FPS = 8
START_NS = 100_000_000_000
FRAME_SEGMENT = 20
FRAME_TICK_START = 2_500_000_000
FRAME_TICK_END = 2_625_000_000
WIDTH = 640
HEIGHT = 360
MASK_RECT = (430, 20, 190, 150)  # x, y, w, h (upper-right neighbour window/street region)
FILL_LUMA = 16  # BT.601 limited-range black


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


def validate_envelope(stdout_text: str, payload_schema: str, scratch: Path, label: str) -> dict:
    trimmed = stdout_text.strip()
    validate_schema("agent_response_envelope.v1.json", trimmed, scratch, f"{label}-env")
    raw_payload = extract_raw_payload(trimmed)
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


def pgm_pixels(data: bytes) -> bytes:
    marker = b"255\n"
    idx = data.find(marker)
    if idx < 0:
        raise ValueError("Malformed PGM header")
    pixels = data[idx + len(marker) :]
    if len(pixels) != WIDTH * HEIGHT:
        raise ValueError(f"Expected {WIDTH * HEIGHT} PGM pixels, got {len(pixels)}")
    return pixels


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
    dropout_manifest = json.loads((DROPOUT / "replay.json").read_bytes())
    mkv_src = DROPOUT / "complete.mkv"
    mkv_sha = sha256_file(mkv_src)
    if mkv_sha != dropout_manifest["files"]["complete.mkv"]:
        raise ValueError("complete.mkv digest differs from delivery-dropout manifest")
    if dropout_manifest["model"] != scene["source_blend_sha256"]:
        raise ValueError("delivery-dropout house blend differs from intrusion scene")

    shutil.copyfile(mkv_src, work / "complete.mkv")
    rel_root = Path("deployment")
    scratch = work / "schema-scratch"
    scratch.mkdir()

    # 1. Import the retained porch recording.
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

    # 2. Export the unmasked synthetic porch frame (before owner privacy mask is declared).
    orig_pgm = work / "original-20.pgm"
    orig_jpg = out / "original-20.jpg"
    orig_pgm_receipt = parse_kv(
        save_ok(
            "original-20-pgm.txt",
            "fss-file",
            "export-movie",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--start-movie-tick",
            str(FRAME_TICK_START),
            "--end-movie-tick",
            str(FRAME_TICK_END),
            "--interpretation",
            "ycbcr",
            "--output",
            "original-20.pgm",
            "--output-format",
            "pgm",
        )
    )
    orig_jpg_receipt = parse_kv(
        save_ok(
            "original-20-jpg.txt",
            "fss-file",
            "export-movie",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--start-movie-tick",
            str(FRAME_TICK_START),
            "--end-movie-tick",
            str(FRAME_TICK_END),
            "--interpretation",
            "ycbcr",
            "--output",
            str(orig_jpg),
            "--output-format",
            "mjpeg",
        )
    )
    os.chmod(orig_jpg, 0o644)
    if orig_jpg_receipt["mjpeg_sha256"] != "sha256:" + sha256_file(orig_jpg):
        raise ValueError("original-20.jpg digest mismatch")

    # 3. Declare & approve the owner privacy mask on sensor:porch.
    rx, ry, rw, rh = MASK_RECT
    mask_args = [
        "privacy-mask",
        "declare",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--sensor",
        "sensor:porch",
        "--resolution",
        f"{WIDTH}x{HEIGHT}",
        "--rect",
        f"{rx},{ry},{rw},{rh}",
    ]
    preview = json.loads(run_cmd(bins / "fss-event", *mask_args).stdout.decode("utf-8"))
    declare_bytes = save_ok(
        "privacy-mask-declare.json",
        "fss-event",
        *mask_args,
        "--approve",
        preview["approval_digest"],
    )
    declare_doc = json.loads(declare_bytes.decode("utf-8"))
    if declare_doc.get("status") != "retained":
        raise ValueError(f"Expected retained privacy mask, got {declare_doc.get('status')}")
    show_bytes = save_ok(
        "privacy-mask-show.json",
        "fss-event",
        "privacy-mask",
        "show",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--sensor",
        "sensor:porch",
    )
    show_doc = json.loads(show_bytes.decode("utf-8"))
    if show_doc["privacy_mask"]["fill"]["luma"] != FILL_LUMA:
        raise ValueError("Unexpected native privacy mask fill luma")

    # 4. Export the genuinely masked derivative (exact PGM + preview JPEG).
    masked_pgm = out / "masked-20.pgm"
    masked_jpg = out / "masked-20.jpg"
    masked_pgm_receipt = parse_kv(
        save_ok(
            "masked-20-pgm.txt",
            "fss-file",
            "export-movie",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--start-movie-tick",
            str(FRAME_TICK_START),
            "--end-movie-tick",
            str(FRAME_TICK_END),
            "--interpretation",
            "ycbcr",
            "--output",
            str(masked_pgm),
            "--output-format",
            "pgm",
        )
    )
    os.chmod(masked_pgm, 0o644)
    masked_jpg_receipt = parse_kv(
        save_ok(
            "masked-20-jpg.txt",
            "fss-file",
            "export-movie",
            "--root",
            rel_root,
            "--site",
            SITE,
            "--import-id",
            import_id,
            "--start-movie-tick",
            str(FRAME_TICK_START),
            "--end-movie-tick",
            str(FRAME_TICK_END),
            "--interpretation",
            "ycbcr",
            "--output",
            str(masked_jpg),
            "--output-format",
            "mjpeg",
        )
    )
    os.chmod(masked_jpg, 0o644)

    # Pixel-by-pixel audit on orig_pgm vs masked_pgm!
    pix_o = pgm_pixels(orig_pgm.read_bytes())
    pix_m = pgm_pixels(masked_pgm.read_bytes())
    orig_non_fill_in_mask = 0
    masked_non_fill_in_mask = 0
    outside_diffs = 0
    for y in range(HEIGHT):
        row = y * WIDTH
        for x in range(WIDTH):
            in_rect = rx <= x < rx + rw and ry <= y < ry + rh
            if in_rect:
                if pix_o[row + x] != FILL_LUMA:
                    orig_non_fill_in_mask += 1
                if pix_m[row + x] != FILL_LUMA:
                    masked_non_fill_in_mask += 1
            elif pix_o[row + x] != pix_m[row + x]:
                outside_diffs += 1
    if masked_non_fill_in_mask != 0 or outside_diffs != 0:
        raise ValueError(
            f"Masked PGM audit failed: non_fill_in_mask={masked_non_fill_in_mask}, outside_diffs={outside_diffs}"
        )

    # Embedded handle audit: downloaded export files must contain zero source handles or URIs.
    export_needles = [
        b"fss://",
        b"sha256:",
        b"sensor:porch",
        import_id.encode("ascii"),
        import_id.removeprefix("sha256:").encode("ascii"),
        masked_pgm_receipt["source_capsule_digest"].removeprefix("sha256:").encode("ascii"),
    ]
    for exported_path in (masked_pgm, masked_jpg):
        raw = exported_path.read_bytes()
        for needle in export_needles:
            if needle in raw:
                raise ValueError(f"Export {exported_path.name} leaked unauthorized handle {needle!r}")

    # 5. Raw extract on masked sensor MUST fail closed with ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001.
    raw_out = work / "refused-raw.h264"
    ex_res = run_cmd(
        bins / "fss-file",
        "extract",
        "--root",
        rel_root,
        "--site",
        SITE,
        "--import-id",
        import_id,
        "--segment",
        str(FRAME_SEGMENT),
        "--output",
        "refused-raw.h264",
        allow_failure=True,
    )
    stderr_text = ex_res.stderr.decode("utf-8").strip()
    if ex_res.returncode == 0 or raw_out.exists() or "ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001" not in stderr_text:
        raise ValueError(f"Expected raw extract privacy refusal, got rc={ex_res.returncode} err={stderr_text}")
    extract_refused = {
        "schema": "fss.website.private_export_refusal.v1",
        "operation": "fss-file extract",
        "sensorId": "sensor:porch",
        "importIdentity": import_id,
        "segment": FRAME_SEGMENT,
        "privacyMaskPolicy": declare_doc["policy_digest"],
        "exitCode": ex_res.returncode,
        "refusalId": "ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001",
        "outputCreated": raw_out.exists(),
        "outputBytes": 0,
        "stderr": stderr_text,
    }
    (out / "extract-refused.json").write_text(
        json.dumps(extract_refused, indent=2) + "\n", encoding="utf-8"
    )

    # 6. Receiving agent orientation receipt showing exact permissions and privacyProjection.
    orient_bytes = save_ok(
        "agent-orient.json",
        "fss",
        "orient",
        "--json",
        "--root",
        rel_root,
        "--view",
        "brief",
    )
    orient_env = validate_envelope(
        orient_bytes.decode("utf-8"),
        "situation_capsule.v1.json",
        scratch,
        "agent-orient",
    )

    # Ensure zero host paths leak into any generated text or JSON file.
    forbidden = [str(work), "/data/", "/home/", "/tmp/"]
    for artifact in sorted(out.iterdir()):
        if artifact.suffix in {".json", ".txt"}:
            body = artifact.read_text(encoding="utf-8")
            for needle in forbidden:
                if needle in body:
                    raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")

    manifest = {
        "schema": "fss.website.private_export.v1",
        "site": SITE,
        "sensorId": "sensor:porch",
        "sceneSha256": sha256_file(scene_path),
        "model": scene["source_blend_sha256"],
        "sourceMovieSha256": mkv_sha,
        "sourceMovieBytes": mkv_src.stat().st_size,
        "importIdentity": import_id,
        "frameSegment": FRAME_SEGMENT,
        "frameSeconds": FRAME_SEGMENT / FPS,
        "width": WIDTH,
        "height": HEIGHT,
        "maskRect": list(MASK_RECT),
        "fillLuma": FILL_LUMA,
        "pixelAudit": {
            "maskedAreaPixels": rw * rh,
            "outsideAreaPixels": WIDTH * HEIGHT - rw * rh,
            "originalDistinctFromFillInMask": orig_non_fill_in_mask,
            "maskedNonFillInMask": masked_non_fill_in_mask,
            "outsideMaskPixelDiffs": outside_diffs,
            "embeddedSourceHandlesFound": 0,
        },
        "policyDigest": declare_doc["policy_digest"],
        "bindingDigest": declare_doc["privacy_mask"]["binding_digest"],
        "redactionTransform": declare_doc["applied_redaction_transform"],
        "originalLineageDigest": orig_pgm_receipt["movie_output_lineage_sha256"],
        "maskedLineageDigest": masked_pgm_receipt["movie_output_lineage_sha256"],
        "agentAnchorSequence": orient_env["payload"]["anchor"]["capsuleSequence"],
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
                str(Path(__file__).with_name("check-private-export.mjs")),
                str(stage),
                str(DROPOUT),
                str(INTRUSION),
            ],
            check=True,
        )
        stage.rename(dest)
