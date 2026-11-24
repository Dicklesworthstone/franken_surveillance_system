"""Produce the native evidence-read receipts for the Juniper House cost exhibit.

Run from any directory with FSS_BIN_DIR pointing to `fss`, `fss-file`, and `fss-event`
(e.g. `/data/cargo-targets/debug`). The destination directory must not already exist.
Every emitted JSON envelope and payload is validated against the repository's Draft 2020-12
schemas (`scripts/json_instance_validate.py`) before the manifest is sealed.
"""

import argparse
import base64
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
PRINCIPAL = "principal:night-watch"
FPS = 8
START_NS = 100_000_000_000
WINDOW_FIRST_SEGMENT = 16
WINDOW_SEGMENT_COUNT = 12
FRAME_SEGMENT = 20
FRAME_TICK_START = 2_500_000_000
FRAME_TICK_END = 2_625_000_000
SUFFICIENT_TOKENS = 25_000
TIGHT_TOKENS = 10_000
SUFFICIENT_READ_BYTES = 8 * 1024 * 1024
TIGHT_READ_BYTES = 64 * 1024
SPOOL_HEADER_LEN = 52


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


def verify_spool_object(root_dir: Path, digest_text: str) -> int:
    if not digest_text.startswith("sha256:"):
        raise ValueError(f"Expected sha256 digest, got {digest_text}")
    hex_digest = digest_text.removeprefix("sha256:")
    obj_path = root_dir / "objects/spool/objects" / hex_digest
    raw = obj_path.read_bytes()
    if len(raw) < SPOOL_HEADER_LEN:
        raise ValueError(f"Spool object {hex_digest} shorter than 52-byte header")
    payload = raw[SPOOL_HEADER_LEN:]
    if sha256_bytes(payload) != hex_digest:
        raise ValueError(f"Spool object {hex_digest} payload digest mismatch")
    return len(payload)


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
    dropout_manifest_path = DROPOUT / "replay.json"
    dropout_manifest = json.loads(dropout_manifest_path.read_bytes())
    mkv_src = DROPOUT / "complete.mkv"
    mkv_sha = sha256_file(mkv_src)
    if mkv_sha != dropout_manifest["files"]["complete.mkv"]:
        raise ValueError("complete.mkv digest differs from delivery-dropout manifest")
    if dropout_manifest["model"] != scene["source_blend_sha256"]:
        raise ValueError("delivery-dropout house blend differs from intrusion scene")

    shutil.copyfile(mkv_src, work / "complete.mkv")
    rel_root = Path("deployment")
    abs_root = (work / rel_root).resolve()
    scratch = work / "schema-scratch"
    scratch.mkdir()

    # 1. Import the retained porch delivery movie into a fresh deployment root.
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
    imp_fields = parse_kv(imp_bytes)
    if imp_fields.get("verified_source_sha256") != f"sha256:{mkv_sha}":
        raise ValueError("Imported verified_source_sha256 differs from complete.mkv")
    import_id = imp_fields["import_identity"]

    # 2. Publish one real porch courier motion candidate (segments 16..27, t=2.0..3.5 s).
    watch_args = [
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
    ]
    preview = json.loads(run_cmd(bins / "fss-event", *watch_args).stdout.decode("utf-8"))
    if not preview.get("candidates"):
        raise ValueError("Expected at least one courier motion candidate on porch window")
    proposal_digest = preview["candidates"][0]["proposal_digest"]
    watch_pub_bytes = save_ok(
        "watch-publish.json",
        "fss-event",
        *watch_args,
        "--approve",
        proposal_digest,
    )
    watch_pub = json.loads(watch_pub_bytes.decode("utf-8"))
    published_cand = watch_pub["candidates"][0]
    if published_cand.get("status") != "published":
        raise ValueError(f"Expected published candidate, got {published_cand.get('status')}")
    event_id = published_cand["event_id"]

    # 3. Query events and explain the published event to get native handles & anchor token.
    query_events_bytes = save_ok(
        "query-events.json",
        "fss",
        "query",
        "--json",
        "--root",
        rel_root,
        "--target",
        "events",
    )
    query_events = validate_envelope(
        query_events_bytes.decode("utf-8"),
        "agent_cognitive_envelope.v1.json",
        scratch,
        "query-events",
    )
    anchor_tokens = [
        prop["statement"].split("Exact authority/effect-history token:", 1)[1].strip()
        for prop in query_events["payload"]["epistemic"]["propositions"]
        if "Exact authority/effect-history token:" in prop["statement"]
    ]
    if len(anchor_tokens) != 1:
        raise ValueError(f"Expected 1 anchor token in query-events, found {len(anchor_tokens)}")
    anchor_token = anchor_tokens[0]

    explain_bytes = save_ok(
        "explain-event.json",
        "fss",
        "explain",
        "--json",
        "--root",
        rel_root,
        "--event-id",
        event_id,
    )
    explain_env = validate_envelope(
        explain_bytes.decode("utf-8"),
        "agent_cognitive_envelope.v1.json",
        scratch,
        "explain-event",
    )
    rev_handles = [
        h for h in explain_env["payload"]["evidenceHandles"] if h["kind"] == "event_revision"
    ]
    man_handles = [
        h for h in explain_env["payload"]["evidenceHandles"] if h["kind"] == "event_manifest"
    ]
    if len(rev_handles) != 1 or len(man_handles) != 1:
        raise ValueError("Expected event_revision and event_manifest handles in explain-event")
    revision_digest = rev_handles[0]["objectDigest"]
    manifest_digest = man_handles[0]["objectDigest"]
    event_revision_obj_bytes = verify_spool_object(abs_root, revision_digest)
    event_manifest_obj_bytes = verify_spool_object(abs_root, manifest_digest)

    # 4. Sufficient token budget (25,000 tokens): H0 summary (5,000) + H1 full synopsis (16,000).
    open_ok_bytes = save_ok(
        "open-sufficient.json",
        "fss",
        "session",
        "open",
        "--json",
        "--root",
        rel_root,
        "--principal",
        PRINCIPAL,
        "--mission",
        "Inspect the porch delivery event under a sufficient evidence budget.",
        "--objective",
        "Compare native H0 summary, one verified camera frame, and H1 full synopsis costs.",
        "--budget-tokens",
        str(SUFFICIENT_TOKENS),
    )
    open_ok = validate_envelope(
        open_ok_bytes.decode("utf-8"),
        "situation_capsule.v1.json",
        scratch,
        "open-sufficient",
    )
    sid_ok = open_ok["sessionId"]

    h0_ok_bytes = save_ok(
        "h0-sufficient.json",
        "fss",
        "query",
        "--json",
        "--target",
        "evidence-hydration",
        "--root",
        abs_root,
        "--principal",
        PRINCIPAL,
        "--session",
        sid_ok,
        "--generation",
        "0",
        "--event-id",
        event_id,
        "--revision-digest",
        revision_digest,
        "--anchor",
        anchor_token,
        "--level",
        "H0",
    )
    h0_ok = validate_envelope(
        h0_ok_bytes.decode("utf-8"),
        "agent_evidence_hydration.v1.json",
        scratch,
        "h0-sufficient",
    )
    h0_desc_digest = h0_ok["payload"]["descriptor"]["descriptorDigest"]
    h0_cursor = h0_ok["payload"]["receipt"]["continuation"]
    h0_artifact_raw = base64.b64decode(h0_ok["payload"]["artifact"]["payloadBase64"])
    if "sha256:" + sha256_bytes(h0_artifact_raw) != h0_ok["payload"]["artifact"]["payloadDigest"]:
        raise ValueError("H0 artifact payloadDigest mismatch")

    h1_ok_bytes = save_ok(
        "h1-sufficient.json",
        "fss",
        "query",
        "--json",
        "--target",
        "evidence-hydration",
        "--root",
        abs_root,
        "--principal",
        PRINCIPAL,
        "--session",
        sid_ok,
        "--generation",
        "0",
        "--event-id",
        event_id,
        "--revision-digest",
        revision_digest,
        "--anchor",
        anchor_token,
        "--level",
        "H1",
        "--descriptor-digest",
        h0_desc_digest,
        "--continuation",
        json.dumps(h0_cursor, separators=(",", ":")),
    )
    h1_ok = validate_envelope(
        h1_ok_bytes.decode("utf-8"),
        "agent_evidence_hydration.v1.json",
        scratch,
        "h1-sufficient",
    )
    h1_artifact_raw = base64.b64decode(h1_ok["payload"]["artifact"]["payloadBase64"])
    if "sha256:" + sha256_bytes(h1_artifact_raw) != h1_ok["payload"]["artifact"]["payloadDigest"]:
        raise ValueError("H1 artifact payloadDigest mismatch")

    # 5. Tight token budget (10,000 tokens): H0 succeeds (5,000 spent, 5,000 left), H1 refused!
    open_tight_bytes = save_ok(
        "open-tight.json",
        "fss",
        "session",
        "open",
        "--json",
        "--root",
        rel_root,
        "--principal",
        PRINCIPAL,
        "--mission",
        "Inspect the porch delivery event under a tight evidence budget.",
        "--objective",
        "Verify fail-closed refusal when remaining budget cannot afford H1 hydration.",
        "--budget-tokens",
        str(TIGHT_TOKENS),
    )
    open_tight = validate_envelope(
        open_tight_bytes.decode("utf-8"),
        "situation_capsule.v1.json",
        scratch,
        "open-tight",
    )
    sid_tight = open_tight["sessionId"]

    h0_tight_bytes = save_ok(
        "h0-tight.json",
        "fss",
        "query",
        "--json",
        "--target",
        "evidence-hydration",
        "--root",
        abs_root,
        "--principal",
        PRINCIPAL,
        "--session",
        sid_tight,
        "--generation",
        "0",
        "--event-id",
        event_id,
        "--revision-digest",
        revision_digest,
        "--anchor",
        anchor_token,
        "--level",
        "H0",
    )
    h0_tight = validate_envelope(
        h0_tight_bytes.decode("utf-8"),
        "agent_evidence_hydration.v1.json",
        scratch,
        "h0-tight",
    )
    h0_tight_cursor = h0_tight["payload"]["receipt"]["continuation"]
    h1_exhausted_res = run_cmd(
        bins / "fss",
        "query",
        "--json",
        "--target",
        "evidence-hydration",
        "--root",
        abs_root,
        "--principal",
        PRINCIPAL,
        "--session",
        sid_tight,
        "--generation",
        "0",
        "--event-id",
        event_id,
        "--revision-digest",
        revision_digest,
        "--anchor",
        anchor_token,
        "--level",
        "H1",
        "--descriptor-digest",
        h0_tight["payload"]["descriptor"]["descriptorDigest"],
        "--continuation",
        json.dumps(h0_tight_cursor, separators=(",", ":")),
        allow_failure=True,
    )
    if h1_exhausted_res.returncode != 5:
        raise ValueError(
            f"Expected exit code 5 on exhausted H1 hydration, got {h1_exhausted_res.returncode}"
        )
    (out / "h1-exhausted.json").write_bytes(h1_exhausted_res.stdout)
    h1_exhausted = validate_envelope(
        h1_exhausted_res.stdout.decode("utf-8"),
        None,
        scratch,
        "h1-exhausted",
    )
    if h1_exhausted["outcome"] != "refused" or h1_exhausted["payload"] is not None:
        raise ValueError("Exhausted H1 hydration must return refused with null payload")

    # 6. One verified camera frame (segment 20 at +2.500 s): select, extract, export MJPEG,
    #    and verify fail-closed refusal under a tight 64 KiB read cap.
    save_ok(
        "frame-20-select.txt",
        "fss-file",
        "select-movie",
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
    )

    scratch_h264 = work / "frame-20.h264"
    extract_bytes = save_ok(
        "frame-20-extract.txt",
        "fss-file",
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
        "frame-20.h264",
    )
    extract_fields = parse_kv(extract_bytes)
    if extract_fields.get("extracted_sha256") != "sha256:" + sha256_file(scratch_h264):
        raise ValueError("Extracted segment 20 digest mismatch")

    frame_jpg = out / "frame-20.jpg"
    export_bytes = save_ok(
        "frame-20-export.txt",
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
        "--max-decode-read-bytes",
        str(SUFFICIENT_READ_BYTES),
        "--output",
        str(frame_jpg),
        "--output-format",
        "mjpeg",
    )
    export_fields = parse_kv(export_bytes)
    os.chmod(frame_jpg, 0o644)
    jpg_bytes = frame_jpg.read_bytes()
    if export_fields.get("mjpeg_sha256") != "sha256:" + sha256_bytes(jpg_bytes):
        raise ValueError("Exported frame-20.jpg digest differs from native mjpeg_sha256")
    if len(jpg_bytes) != int(export_fields["mjpeg_bytes"]):
        raise ValueError("Exported frame-20.jpg byte length differs from mjpeg_bytes")
    if jpg_bytes[:2] != b"\xff\xd8" or jpg_bytes[-2:] != b"\xff\xd9":
        raise ValueError("Exported frame-20.jpg is not a single standalone JPEG image")

    # Tight byte-budget refusal on the exact same camera frame (64 KiB cap < 7.59 MiB custody read).
    fail_jpg = work / "frame-20-exhausted.jpg"
    fail_res = run_cmd(
        bins / "fss-file",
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
        "--max-decode-read-bytes",
        str(TIGHT_READ_BYTES),
        "--output",
        "frame-20-exhausted.jpg",
        "--output-format",
        "mjpeg",
        allow_failure=True,
    )
    if fail_res.returncode == 0 or fail_jpg.exists():
        raise ValueError("Expected tight 64 KiB read cap to refuse frame export without writing output")
    frame_exhausted_receipt = {
        "schema": "fss.website.evidence_read_frame_refusal.v1",
        "operation": "fss-file export-movie",
        "importIdentity": import_id,
        "segment": FRAME_SEGMENT,
        "movieTickStart": FRAME_TICK_START,
        "movieTickEnd": FRAME_TICK_END,
        "maxReadBytes": TIGHT_READ_BYTES,
        "sufficientReadBytes": SUFFICIENT_READ_BYTES,
        "measuredDecodeSourceBytesRead": int(export_fields["movie_decode_source_bytes_read"]),
        "deliveredFrameBytes": len(jpg_bytes),
        "exitCode": fail_res.returncode,
        "outputCreated": fail_jpg.exists(),
        "outputBytes": 0,
        "stderr": fail_res.stderr.decode("utf-8").strip(),
    }
    (out / "frame-20-exhausted.json").write_text(
        json.dumps(frame_exhausted_receipt, indent=2) + "\n",
        encoding="utf-8",
    )

    # Confirm no generated text/JSON receipt leaks temporary or host filesystem paths.
    forbidden_substrings = [str(work), "/data/", "/home/", "/tmp/"]
    for artifact in sorted(out.iterdir()):
        if artifact.suffix in {".json", ".txt"}:
            body = artifact.read_text(encoding="utf-8")
            for needle in forbidden_substrings:
                if needle in body:
                    raise ValueError(f"Generated artifact {artifact.name} leaked local path {needle}")

    manifest = {
        "schema": "fss.website.evidence_read.v1",
        "site": SITE,
        "principal": PRINCIPAL,
        "sceneSha256": sha256_file(scene_path),
        "model": scene["source_blend_sha256"],
        "sourceMovieSha256": mkv_sha,
        "sourceMovieBytes": mkv_src.stat().st_size,
        "fps": FPS,
        "windowSegments": [WINDOW_FIRST_SEGMENT, WINDOW_FIRST_SEGMENT + WINDOW_SEGMENT_COUNT - 1],
        "frameSegment": FRAME_SEGMENT,
        "frameSeconds": FRAME_SEGMENT / FPS,
        "eventId": event_id,
        "revisionDigest": revision_digest,
        "manifestDigest": manifest_digest,
        "anchorToken": anchor_token,
        "sufficientSessionId": sid_ok,
        "tightSessionId": sid_tight,
        "sufficientBudget": {
            "tokens": SUFFICIENT_TOKENS,
            "readBytes": SUFFICIENT_READ_BYTES,
        },
        "tightBudget": {
            "tokens": TIGHT_TOKENS,
            "readBytes": TIGHT_READ_BYTES,
        },
        "measuredObjects": {
            "h0CanonicalArtifactBytes": len(h0_artifact_raw),
            "h1CanonicalArtifactBytes": len(h1_artifact_raw),
            "eventRevisionObjectBytes": event_revision_obj_bytes,
            "eventManifestObjectBytes": event_manifest_obj_bytes,
            "frameJpegBytes": len(jpg_bytes),
            "frameH264Bytes": int(extract_fields["extracted_bytes"]),
            "frameLumaBytes": int(export_fields["movie_cached_luma_bytes"]),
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
                str(Path(__file__).with_name("check-evidence-read.mjs")),
                str(stage),
                str(DROPOUT),
                str(INTRUSION),
            ],
            check=True,
        )
        stage.rename(dest)
