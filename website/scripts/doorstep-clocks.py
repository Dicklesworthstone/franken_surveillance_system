"""Generate the Juniper House 'Two clocks at the doorstep' exhibit (fss-juniper-clock-4l5oi).

Runs the real native `fss-file import` and `fss-event corroborate` binaries over the published
Juniper House doorstep recordings (drive + porch MJPEG) across five explicit capture-clock
steps on both sides of the fixed 500 ms corroboration time gate while keeping camera pixels
byte-for-byte identical and leaving the live policy unchanged.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

WEB = Path(__file__).resolve().parents[1]
EVIDENCE = WEB / "public/evidence"
RIG = WEB / "public/films/rig.json"

BASE_CAPTURE_NS = 1_700_000_000_000_000_000
RECEIVE_NS = 1_700_000_020_000_000_000
UNCERTAINTY_NS = 1_000_000  # +/- 1 ms capture uncertainty
TIME_GATE_NS = 500_000_000  # fixed 500 ms live corroboration gate
DISTANCE_GATE_M = "1"
SITE_ID = "site:juniper-doorstep-clocks"

# Explicit capture-clock offsets (ms) applied to the drive camera while keeping pixels identical.
# At 0 ms: arrival sighting (drive seg 23 at 5.750 s, porch seg 22 at 5.500 s) has sep 252 ms;
# departure sighting (drive seg 39 at 9.750 s, porch seg 41 at 10.250 s) has sep 502 ms.
STEPS = [
    {"id": "minus-250ms", "offsetMs": -250, "label": "-250 ms (exact arrival alignment)"},
    {"id": "zero-ms", "offsetMs": 0, "label": "0 ms (nominal take)"},
    {"id": "plus-200ms", "offsetMs": 200, "label": "+200 ms (near arrival gate edge)"},
    {"id": "plus-250ms", "offsetMs": 250, "label": "+250 ms (arrival 2 ms past gate)"},
    {"id": "plus-1500ms", "offsetMs": 1500, "label": "+1500 ms (all pairs outside gate)"},
]


def sha256_pin(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for line in text.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def extract_mjpeg_frame(mjpeg_bytes: bytes, frame_index: int) -> bytes:
    """Extract one verbatim JPEG frame (SOI FF D8 .. EOI FF D9) from an MJPEG stream."""
    frames = []
    pos = 0
    n = len(mjpeg_bytes)
    while pos < n:
        soi = mjpeg_bytes.find(b"\xff\xd8", pos)
        if soi < 0:
            break
        eoi = mjpeg_bytes.find(b"\xff\xd9", soi + 2)
        if eoi < 0:
            break
        frames.append(mjpeg_bytes[soi : eoi + 2])
        pos = eoi + 2
    if frame_index >= len(frames):
        raise ValueError(f"Requested frame {frame_index}, but stream has only {len(frames)} frames")
    return frames[frame_index]


def build(out: Path, work: Path, bins: Path) -> None:
    rig = json.loads(RIG.read_text())
    index = json.loads((EVIDENCE / "index.json").read_text())
    views = index["delivery"]["views"]
    zone = rig["cases"]["delivery"]["zone"]
    fps = str(rig["recording"]["nativeFps"])

    def run(binary: str, args: list[str]) -> bytes:
        res = subprocess.run(
            [str(bins / binary), *args],
            cwd=work,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return res.stdout

    # Copy exact verbatim MJPEG clips into work directory and verify against published evidence index.
    sources = {}
    for cam in ("porch", "drive"):
        view = views[cam]
        src_path = EVIDENCE / f"{view['asset']}.mjpeg"
        raw = src_path.read_bytes()
        pin = sha256_pin(raw)
        if pin != view["inputDigest"]:
            raise ValueError(f"Source digest drift for {cam}: {pin} != {view['inputDigest']}")
        (work / f"{cam}.mjpeg").write_bytes(raw)
        sources[cam] = {"bytes": raw, "sha256": pin, "size": len(raw)}

    # Extract verbatim JPEG frames for the doorstep sighting (drive seg 23, porch seg 22).
    drive_still = extract_mjpeg_frame(sources["drive"]["bytes"], 23)
    porch_still = extract_mjpeg_frame(sources["porch"]["bytes"], 22)
    (out / "drive-frame-23.jpg").write_bytes(drive_still)
    (out / "porch-frame-22.jpg").write_bytes(porch_still)

    # Import porch once into the disposable deployment at the reference clock.
    root_dir = work / "deployment"
    scope = ["--root", str(root_dir), "--site", SITE_ID]

    porch_import_raw = run(
        "fss-file",
        [
            "import",
            *scope,
            "--input",
            "porch.mjpeg",
            "--sensor",
            "sensor:porch",
            "--stream",
            "stream:doorstep-porch",
            "--media-format",
            "mjpeg",
            "--receive-time-ns",
            str(RECEIVE_NS),
            "--capture-start-ns",
            str(BASE_CAPTURE_NS),
            "--capture-uncertainty-ns",
            str(UNCERTAINTY_NS),
            "--assumed-fps",
            fps,
        ],
    )
    (out / "porch-import.txt").write_bytes(porch_import_raw)
    porch_kv = parse_kv(porch_import_raw.decode())
    if porch_kv["verified_source_sha256"] != sources["porch"]["sha256"]:
        raise ValueError("Porch import digest mismatch")

    drive_ground = ",".join(map(str, rig["cameras"]["drive"]["imageToGround"]))
    porch_ground = ",".join(map(str, rig["cameras"]["porch"]["imageToGround"]))
    zone_arg = f"{zone['id']}:{','.join(map(str, zone['rect']))}"

    step_records = []
    policy_digest_ref = None

    for step in STEPS:
        sid = step["id"]
        offset_ms = step["offsetMs"]
        drive_start_ns = BASE_CAPTURE_NS + offset_ms * 1_000_000

        # Import exact same drive.mjpeg bytes with explicit capture clock offset (distinct import generation).
        drive_import_raw = run(
            "fss-file",
            [
                "import",
                *scope,
                "--input",
                "drive.mjpeg",
                "--sensor",
                "sensor:drive",
                "--stream",
                f"stream:doorstep-drive-{sid}",
                "--media-format",
                "mjpeg",
                "--receive-time-ns",
                str(RECEIVE_NS),
                "--capture-start-ns",
                str(drive_start_ns),
                "--capture-uncertainty-ns",
                str(UNCERTAINTY_NS),
                "--assumed-fps",
                fps,
            ],
        )
        drive_import_file = f"drive-import-{sid}.txt"
        (out / drive_import_file).write_bytes(drive_import_raw)
        drive_kv = parse_kv(drive_import_raw.decode())
        if drive_kv["verified_source_sha256"] != sources["drive"]["sha256"]:
            raise ValueError(f"Drive source bytes changed at step {sid}")

        # Run native fss-event corroborate with IDENTICAL fixed 500 ms live policy.
        pair_raw = run(
            "fss-event",
            [
                "corroborate",
                *scope,
                "--interpretation",
                "ycbcr",
                "--zone",
                zone_arg,
                "--time-gate-ns",
                str(TIME_GATE_NS),
                "--distance-gate",
                DISTANCE_GATE_M,
                "--failure-domain",
                "replay:juniper-scene=drive,porch",
                "--failure-domain",
                "clock:juniper-timeline=drive,porch",
                "--camera",
                f"drive:{drive_kv['import_identity']}",
                "--ground",
                f"drive:{drive_ground}",
                "--camera",
                f"porch:{porch_kv['import_identity']}",
                "--ground",
                f"porch:{porch_ground}",
            ],
        )
        pair_file = f"pair-{sid}.json"
        (out / pair_file).write_bytes(pair_raw)
        pair = json.loads(pair_raw.decode())

        if policy_digest_ref is None:
            policy_digest_ref = pair["policy_digest"]
        elif pair["policy_digest"] != policy_digest_ref:
            raise ValueError(f"Policy digest changed between steps: {pair['policy_digest']} != {policy_digest_ref}")

        drive_entry = next(e for e in pair["entries"] if e["camera"] == "drive" and e["segment"] == 23)
        porch_entry = next(e for e in pair["entries"] if e["camera"] == "porch" and e["segment"] == 22)

        step_records.append(
            {
                "id": sid,
                "label": step["label"],
                "offsetMs": offset_ms,
                "driveCaptureStartNs": str(drive_start_ns),
                "porchCaptureStartNs": str(BASE_CAPTURE_NS),
                "driveImportFile": drive_import_file,
                "porchImportFile": "porch-import.txt",
                "pairReportFile": pair_file,
                "driveImportIdentity": drive_kv["import_identity"],
                "driveImportRoot": drive_kv["import_root"],
                "porchImportIdentity": porch_kv["import_identity"],
                "porchImportRoot": porch_kv["import_root"],
                "driveSourceSha256": drive_kv["verified_source_sha256"],
                "porchSourceSha256": porch_kv["verified_source_sha256"],
                "policyDigest": pair["policy_digest"],
                "candidateCount": pair["candidate_count"],
                "driveEntryCaptureNs": [str(x) for x in drive_entry["capture_ns"]],
                "porchEntryCaptureNs": [str(x) for x in porch_entry["capture_ns"]],
                "driveDisposition": drive_entry["disposition"],
                "porchDisposition": porch_entry["disposition"],
            }
        )

    files = {
        p.name: sha256_pin(p.read_bytes())
        for p in sorted(out.iterdir())
        if p.is_file() and p.name != "replay.json"
    }
    manifest = {
        "schema": "fss.website.doorstep_clocks.v1",
        "siteId": SITE_ID,
        "baseCaptureNs": str(BASE_CAPTURE_NS),
        "captureUncertaintyNs": UNCERTAINTY_NS,
        "timeGateNs": TIME_GATE_NS,
        "distanceGateMetres": float(DISTANCE_GATE_M),
        "policyDigest": policy_digest_ref,
        "sources": {
            "drive": {"sha256": sources["drive"]["sha256"], "bytes": sources["drive"]["size"], "still": "drive-frame-23.jpg", "segment": 23},
            "porch": {"sha256": sources["porch"]["sha256"], "bytes": sources["porch"]["size"], "still": "porch-frame-22.jpg", "segment": 22},
        },
        "steps": step_records,
        "files": files,
    }
    (out / "replay.json").write_text(json.dumps(manifest, indent=2) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        type=Path,
        default=WEB / "public/watch/doorstep-clocks",
    )
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    dest = args.destination.resolve()
    if dest.exists() and not args.overwrite:
        parser.error("Destination exists; pass --overwrite to regenerate.")
    bins = Path(os.environ.get("FSS_BIN_DIR", "/data/cargo-targets/debug")).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp) / "work"
        stage = Path(tmp) / "stage"
        work.mkdir()
        stage.mkdir()
        build(stage, work, bins)
        subprocess.run(
            ["node", str(Path(__file__).with_name("check-doorstep-clocks.mjs")), str(stage)],
            check=True,
        )
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)


if __name__ == "__main__":
    main()
