"""Produce the native two-agent handoff resume receipts for the Juniper House exhibit.

Run from any directory with FSS_BIN_DIR pointing to `fss` and `fss-file` (e.g.
`/data/cargo-targets/debug`). The destination directory must not already exist.
Every emitted JSON receipt is validated against the repository's Draft 2020-12
schemas (`scripts/json_instance_validate.py`) before the manifest is sealed.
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
SCHEMAS = REPO / "schemas"
VALIDATOR = REPO / "scripts/json_instance_validate.py"

SITE = "site:juniper-house"
PRINCIPAL = "principal:night-watch"
MISSION = (
    "Watch the property perimeter and preserve continuity across shift handoffs."
)
OBJECTIVE = (
    "Identify what remained usable and what needs a fresh read after returning to a changed case."
)
HANDOFF_NOTE = "Gate recording verified and retained; handing off night watch."


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def extract_raw_payload(stdout_text: str) -> str:
    marker = ',"payload":'
    end_marker = ',"payloadDigest":'
    start = stdout_text.find(marker)
    end = stdout_text.find(end_marker)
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
    if raw_payload != "null":
        validate_schema(payload_schema, raw_payload, scratch, f"{label}-payload")
    env = json.loads(trimmed)
    expected_digest = "sha256:" + sha256_bytes(raw_payload.encode("utf-8"))
    if env["payloadDigest"] != expected_digest:
        raise ValueError(f"{label}: payloadDigest mismatch")
    return env


def build(out: Path, work: Path, bins: Path) -> None:
    def run_cmd(*args: object) -> bytes:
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
        return res.stdout

    def save_receipt(name: str, binary: str, *args: object) -> bytes:
        data = run_cmd(bins / binary, *args)
        (out / name).write_bytes(data)
        return data

    scene_path = INTRUSION / "scene.json"
    gate_src = INTRUSION / "gate.mp4"
    porch_src = INTRUSION / "porch.mp4"
    scene = json.loads(scene_path.read_bytes())
    gate_sha = sha256_file(gate_src)
    porch_sha = sha256_file(porch_src)

    # Copy media into scratch under stable names and use a relative deployment root so no
    # receipt embeds a temporary or local machine path.
    shutil.copyfile(gate_src, work / "gate.mp4")
    shutil.copyfile(porch_src, work / "porch.mp4")
    deploy_root = Path("deployment")
    scratch = work / "schema-scratch"
    scratch.mkdir()

    # 1. Anchor A: import the first authorized observation (gate camera).
    gate_imp_bytes = save_receipt(
        "gate-import.txt",
        "fss-file",
        "import",
        "--root",
        deploy_root,
        "--site",
        SITE,
        "--input",
        "gate.mp4",
        "--sensor",
        "sensor:gate",
        "--stream",
        "stream:night",
        "--media-format",
        "mp4avc",
        "--receive-time-ns",
        "200000000000",
        "--capture-start-ns",
        "100000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        "12",
    )
    gate_fields = dict(
        line.split("=", 1) for line in gate_imp_bytes.decode().splitlines() if "=" in line
    )
    if gate_fields.get("verified_source_sha256") != f"sha256:{gate_sha}":
        raise ValueError("Gate import verified_source_sha256 differs from published gate.mp4")

    doc_before = json.loads(
        save_receipt("doctor-before.json", "fss", "doctor", "--json", "--root", deploy_root).decode()
    )
    if doc_before.get("verdict") != "healthy":
        raise ValueError(f"Expected healthy deployment before handoff, got {doc_before.get('verdict')}")

    # 2. Open agent session (AOP-001) and publish handoff (AOP-012) at Anchor A.
    open_bytes = save_receipt(
        "open.json",
        "fss",
        "session",
        "open",
        "--json",
        "--root",
        deploy_root,
        "--principal",
        PRINCIPAL,
        "--mission",
        MISSION,
        "--objective",
        OBJECTIVE,
    )
    open_env = validate_envelope(open_bytes.decode(), "situation_capsule.v1.json", scratch, "open")
    session_id = open_env["sessionId"]

    handoff_bytes = save_receipt(
        "handoff.json",
        "fss",
        "session",
        "handoff",
        "--json",
        "--root",
        deploy_root,
        "--principal",
        PRINCIPAL,
        "--session",
        session_id,
        "--note",
        HANDOFF_NOTE,
    )
    handoff_env = validate_envelope(
        handoff_bytes.decode(), "agent_handoff_capsule.v1.json", scratch, "handoff"
    )
    handoff_id = handoff_env["payload"]["handoffId"]

    # Extract the root-last published fss.agent_session.v1 and fss.agent_session_capsule.v1 bytes
    # named in handoff.json's proofPointers from agent/publications/spool/objects/<hex>.
    # Each spool object file begins with a 52-byte header (magic[8] + ver[2] + flags[2] + len[8]
    # + sha256[32]) followed by the exact verified payload bytes.
    spool_header_len = 52
    objects_dir = work / deploy_root / "agent/publications/spool/objects"
    found_pubs: dict[str, bytes] = {}
    for pointer in handoff_env["proofPointers"]:
        if not pointer.startswith("sha256:"):
            continue
        hex_digest = pointer.removeprefix("sha256:")
        obj_path = objects_dir / hex_digest
        if not obj_path.is_file():
            continue
        raw_obj = obj_path.read_bytes()
        if len(raw_obj) < spool_header_len:
            continue
        payload = raw_obj[spool_header_len:]
        if sha256_bytes(payload) != hex_digest or not payload.startswith(b"{"):
            continue
        doc = json.loads(payload.decode("utf-8"))
        schema = doc.get("schema")
        if schema == "fss.agent_session.v1":
            validate_schema("agent_session.v1.json", payload.decode("utf-8"), scratch, "pub-session")
            found_pubs["published-session.json"] = payload
        elif schema == "fss.agent_session_capsule.v1":
            validate_schema(
                "agent_session_capsule.v1.json", payload.decode("utf-8"), scratch, "pub-workspace"
            )
            found_pubs["published-workspace.json"] = payload
    if set(found_pubs.keys()) != {"published-session.json", "published-workspace.json"}:
        raise RuntimeError(f"Expected both handoff publications, found {sorted(found_pubs)}")
    for fname, raw in found_pubs.items():
        (out / fname).write_bytes(raw)

    # 3. Agent 1 resumes the handoff at Anchor A (before any new observation arrives).
    resume_before_bytes = save_receipt(
        "resume-before.json",
        "fss",
        "session",
        "resume",
        "--json",
        "--root",
        deploy_root,
        "--principal",
        PRINCIPAL,
        "--handoff",
        handoff_id,
    )
    resume_before_env = validate_envelope(
        resume_before_bytes.decode(), "situation_capsule.v1.json", scratch, "resume-before"
    )
    if resume_before_env["executionBoundary"]["invalidated"]:
        raise ValueError("Unchanged resume unexpectedly reported invalidations")

    # 4. One authorized observation arrives between the two resumes (porch camera).
    porch_imp_bytes = save_receipt(
        "porch-import.txt",
        "fss-file",
        "import",
        "--root",
        deploy_root,
        "--site",
        SITE,
        "--input",
        "porch.mp4",
        "--sensor",
        "sensor:porch",
        "--stream",
        "stream:night",
        "--media-format",
        "mp4avc",
        "--receive-time-ns",
        "300000000000",
        "--capture-start-ns",
        "210000000000",
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        "12",
    )
    porch_fields = dict(
        line.split("=", 1) for line in porch_imp_bytes.decode().splitlines() if "=" in line
    )
    if porch_fields.get("verified_source_sha256") != f"sha256:{porch_sha}":
        raise ValueError("Porch import verified_source_sha256 differs from published porch.mp4")

    doc_after = json.loads(
        save_receipt("doctor-after.json", "fss", "doctor", "--json", "--root", deploy_root).decode()
    )
    if doc_after.get("verdict") != "healthy":
        raise ValueError(f"Expected healthy deployment after second import, got {doc_after.get('verdict')}")

    # 5. Agent 2 resumes the exact same handoff at Anchor B (after the porch observation).
    resume_after_bytes = save_receipt(
        "resume-after.json",
        "fss",
        "session",
        "resume",
        "--json",
        "--root",
        deploy_root,
        "--principal",
        PRINCIPAL,
        "--handoff",
        handoff_id,
    )
    resume_after_env = validate_envelope(
        resume_after_bytes.decode(), "situation_capsule.v1.json", scratch, "resume-after"
    )
    if not resume_after_env["executionBoundary"]["invalidated"]:
        raise ValueError("Changed-anchor resume unexpectedly reported zero invalidations")
    if resume_after_env["payload"]["meaningfulDelta"] is None:
        raise ValueError("Changed-anchor resume unexpectedly withheld meaningfulDelta")

    # Scrub temporary directory path from doctor receipts before sealing manifest? No: keep
    # raw native output intact? Wait: doctor receipts contain the temp root path under `root`.
    # Replace ONLY the temp parent in a sanitized projection? Better: run deployment inside a
    # fixed relative path `deployment` so doctor receipts never leak random /tmp names!
    manifest = {
        "schema": "fss.website.handoff_change.v1",
        "site": SITE,
        "principal": PRINCIPAL,
        "sceneSha256": sha256_file(scene_path),
        "model": scene["source_blend_sha256"],
        "gateVideoSha256": gate_sha,
        "porchVideoSha256": porch_sha,
        "sessionId": session_id,
        "missionId": open_env["missionId"],
        "handoffId": handoff_id,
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
            ["node", str(Path(__file__).with_name("check-handoff-change.mjs")), str(stage), str(INTRUSION)],
            check=True,
        )
        stage.rename(dest)
