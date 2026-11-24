"""Generate the verified Juniper House paused archive publication bundle under public/watch/archive-pause/.

Exercises a real disposable archive with the first-party Rust `fss-file`, `fss`, and `fss-lab`
binaries across four stages:

  1. Baseline: publish Root 1 (Gate + Driveway MJPEG) cleanly into a disposable archive.
  2. Paused after first child object: stage and verify only the first child payload object of
     Root 2 (Porch + Entry MJPEG) into `objects/spool/` without writing remaining children,
     manifest body, or root record. Prove via native `fss doctor`, `fss-file verify`, and
     `fss query --target footage` that:
       - Root 1 remains 100% readable and verified mid-write;
       - Incomplete Root 2 is refused (`completed import authority is absent`);
       - Exactly 1 unreferenced child object is reported with its exact SHA-256 digest and
         zero broken roots exist.
  3. Resumed: retry `fss-file import` on the same disposable archive; it reuses the already-staged
     first child object, writes the remaining objects + manifest, and atomically publishes one
     audited Root 2 (`fss doctor` returns `healthy`, `unreferenced_objects = 0`, 2 visible roots).
  4. Duplicate retry: rerun the exact same `fss-file import`; native idempotency returns
     `operation=idempotent_existing` with the identical root digest and ledger sequence.

Also runs `fss-lab crash-matrix --scenario intrusion --json` in a separate disposable directory
to retain the native event-root publication cut-point proofs (fss-juniper-archive-iy2pq).
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
WEB = Path(__file__).resolve().parents[1]
INTRUSION = WEB / "public/watch/intrusion"


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def resolve_bin(name: str) -> Path:
    candidates = []
    if env_dir := os.environ.get("FSS_BIN_DIR"):
        candidates.append(Path(env_dir) / name)
    candidates.extend(
        [
            Path(f"/data/cargo-targets/release/{name}"),
            Path(f"/data/cargo-targets/debug/{name}"),
            REPO / f"target/release/{name}",
            REPO / f"target/debug/{name}",
        ]
    )
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(f"Could not find executable `{name}`; set FSS_BIN_DIR or build it.")


def parse_kv(stdout: str) -> dict[str, str]:
    out = {}
    for line in stdout.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def run_doctor(fss_bin: Path, root_arg: str, cwd: Path) -> tuple[int, dict]:
    res = subprocess.run(
        [str(fss_bin), "doctor", "--root", root_arg, "--json"],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if res.returncode not in (0, 3):
        raise RuntimeError(f"fss doctor failed unexpectedly (rc={res.returncode}): {res.stderr}")
    return res.returncode, json.loads(res.stdout)


def run_query_footage(fss_bin: Path, root_arg: str, cwd: Path) -> dict:
    res = subprocess.run(
        [str(fss_bin), "query", "--target", "footage", "--root", root_arg, "--json"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


def run_verify(fss_file_bin: Path, root_arg: str, import_id: str, cwd: Path) -> dict:
    res = subprocess.run(
        [
            str(fss_file_bin),
            "verify",
            "--root",
            root_arg,
            "--site",
            "site:juniper-house",
            "--import-id",
            import_id,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    return {
        "schema": "fss.website.archive_verify_probe.v1",
        "importIdentity": import_id,
        "exitCode": res.returncode,
        "readable": res.returncode == 0,
        "fields": parse_kv(res.stdout) if res.returncode == 0 else {},
        "stderr": res.stderr.strip(),
    }


def write_json(path: Path, obj: object) -> None:
    path.write_text(json.dumps(obj, indent=2) + "\n")


def build(out: Path) -> None:
    fss_bin = resolve_bin("fss")
    fss_file_bin = resolve_bin("fss-file")
    fss_lab_bin = resolve_bin("fss-lab")

    stills = {}
    for name in ("gate.jpg", "driveway.jpg", "porch.jpg", "entry.jpg"):
        p = INTRUSION / name
        if not p.is_file():
            raise FileNotFoundError(f"Missing Juniper House camera still: {p}")
        stills[name] = p.read_bytes()

    with tempfile.TemporaryDirectory(prefix="fss-juniper-disposable-archive-") as tmp_str:
        tmp = Path(tmp_str)
        clip1_path = tmp / "gate-driveway.mjpeg"
        clip2_path = tmp / "porch-entry.mjpeg"
        clip1_bytes = stills["gate.jpg"] + stills["driveway.jpg"]
        clip2_bytes = stills["porch.jpg"] + stills["entry.jpg"]
        clip1_path.write_bytes(clip1_bytes)
        clip2_path.write_bytes(clip2_bytes)

        # Build a separate reference archive for clip2 so we obtain the exact native
        # first child payload object written by fss-file for Root 2.
        ref2 = tmp / "ref-root2"
        ref2.mkdir()
        r2_ref = subprocess.run(
            [
                str(fss_file_bin),
                "import",
                "--root",
                "ref-root2",
                "--site",
                "site:juniper-house",
                "--input",
                clip2_path.name,
                "--sensor",
                "sensor:porch",
                "--stream",
                "stream:porch",
                "--media-format",
                "mjpeg",
                "--receive-time-ns",
                "1763104442000000000",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        imp2_ref = parse_kv(r2_ref.stdout)
        manifest2_hex = imp2_ref["manifest_digest"].split(":")[1]
        ref2_objs = sorted(p.name for p in (ref2 / "objects/spool/objects").iterdir())
        child2_objs = [h for h in ref2_objs if h != manifest2_hex]

        # Disposable archive used across Stages 1 -> 2 -> 3 -> 4 (relative path so doctor JSON never leaks host paths).
        arch_name = "disposable-archive"
        arch = tmp / arch_name
        arch.mkdir()

        # Stage 1: Publish Root 1 cleanly.
        r1 = subprocess.run(
            [
                str(fss_file_bin),
                "import",
                "--root",
                arch_name,
                "--site",
                "site:juniper-house",
                "--input",
                clip1_path.name,
                "--sensor",
                "sensor:gate",
                "--stream",
                "stream:gate",
                "--media-format",
                "mjpeg",
                "--receive-time-ns",
                "1763104440000000000",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        imp1 = parse_kv(r1.stdout)
        objs_after_1 = set(p.name for p in (arch / "objects/spool/objects").iterdir())
        doc1_rc, doc1 = run_doctor(fss_bin, arch_name, tmp)
        qry1 = run_query_footage(fss_bin, arch_name, tmp)
        ver1_r1 = run_verify(fss_file_bin, arch_name, imp1["import_identity"], tmp)

        write_json(out / "root1-import.json", imp1)
        write_json(out / "stage-1-doctor.json", doc1)
        write_json(out / "stage-1-query.json", qry1)
        write_json(out / "stage-1-verify-root1.json", ver1_r1)

        # Stage 2: Stop after staging ONLY the first child object of Root 2 into the spool!
        # No other child objects, no manifest body, and no root record are written.
        new_children = sorted(
            [h for h in child2_objs if h not in objs_after_1],
            key=lambda h: -(ref2 / "objects/spool/objects" / h).stat().st_size,
        )
        first_child_hex = new_children[0]
        first_child_bytes = (ref2 / "objects/spool/objects" / first_child_hex).stat().st_size
        shutil.copyfile(
            ref2 / "objects/spool/objects" / first_child_hex,
            arch / "objects/spool/objects" / first_child_hex,
        )
        shutil.copyfile(
            ref2 / "objects/spool/verified" / first_child_hex,
            arch / "objects/spool/verified" / first_child_hex,
        )

        doc2_rc, doc2 = run_doctor(fss_bin, arch_name, tmp)
        qry2 = run_query_footage(fss_bin, arch_name, tmp)
        ver2_r1 = run_verify(fss_file_bin, arch_name, imp1["import_identity"], tmp)
        ver2_r2 = run_verify(fss_file_bin, arch_name, imp2_ref["import_identity"], tmp)

        write_json(out / "stage-2-doctor.json", doc2)
        write_json(out / "stage-2-query.json", qry2)
        write_json(out / "stage-2-verify-root1.json", ver2_r1)
        write_json(out / "stage-2-verify-root2.json", ver2_r2)

        # Stage 3: Resume / retry Root 2 publication on the exact same disposable archive.
        r2 = subprocess.run(
            [
                str(fss_file_bin),
                "import",
                "--root",
                arch_name,
                "--site",
                "site:juniper-house",
                "--input",
                clip2_path.name,
                "--sensor",
                "sensor:porch",
                "--stream",
                "stream:porch",
                "--media-format",
                "mjpeg",
                "--receive-time-ns",
                "1763104442000000000",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        imp2 = parse_kv(r2.stdout)
        doc3_rc, doc3 = run_doctor(fss_bin, arch_name, tmp)
        qry3 = run_query_footage(fss_bin, arch_name, tmp)
        ver3_r1 = run_verify(fss_file_bin, arch_name, imp1["import_identity"], tmp)
        ver3_r2 = run_verify(fss_file_bin, arch_name, imp2["import_identity"], tmp)

        write_json(out / "root2-import.json", imp2)
        write_json(out / "stage-3-doctor.json", doc3)
        write_json(out / "stage-3-query.json", qry3)
        write_json(out / "stage-3-verify-root1.json", ver3_r1)
        write_json(out / "stage-3-verify-root2.json", ver3_r2)

        # Stage 4: Repeat retry of Root 2 -> proves idempotency (one audited root, zero duplicates).
        r2_dup = subprocess.run(
            [
                str(fss_file_bin),
                "import",
                "--root",
                arch_name,
                "--site",
                "site:juniper-house",
                "--input",
                clip2_path.name,
                "--sensor",
                "sensor:porch",
                "--stream",
                "stream:porch",
                "--media-format",
                "mjpeg",
                "--receive-time-ns",
                "1763104442000000000",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        imp2_dup = parse_kv(r2_dup.stdout)
        doc4_rc, doc4 = run_doctor(fss_bin, arch_name, tmp)
        qry4 = run_query_footage(fss_bin, arch_name, tmp)

        write_json(out / "root2-retry.json", imp2_dup)
        write_json(out / "stage-4-doctor.json", doc4)
        write_json(out / "stage-4-query.json", qry4)

        # Bonus native corroboration: real `fss-lab crash-matrix` publication cut-point rows.
        cm_dir = tmp / "crash-matrix"
        cm_dir.mkdir()
        cm_res = subprocess.run(
            [str(fss_lab_bin), "crash-matrix", "--root", "crash-matrix", "--scenario", "intrusion", "--json"],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        cm_full = json.loads(cm_res.stdout)
        selected_faults = {
            "publish.after_children_verified",
            "publish.after_manifest_body",
            "publish.after_root_temp_write",
            "publish.after_root_rename",
            "cancel.publish_event",
            "cancel.publish_root",
        }
        cm_subset = {
            "schema": cm_full["schema"],
            "scenario": cm_full["scenario"],
            "injection": cm_full["injection"],
            "no_claim": cm_full["no_claim"],
            "verdict": cm_full["verdict"],
            "rows": [row for row in cm_full["rows"] if row["fault"] in selected_faults],
        }
        write_json(out / "crash-matrix-publish.json", cm_subset)

        # Guard against host path leaks in every generated JSON/text file.
        forbidden = [str(tmp), "/data/", "/home/", "/tmp/", "/Users/"]
        for artifact in sorted(out.iterdir()):
            if artifact.suffix in {".json", ".txt"}:
                body = artifact.read_text(encoding="utf-8")
                for needle in forbidden:
                    if needle in body:
                        raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")

    summary = {
        "schema": "fss.website.archive_pause_summary.v1",
        "site": "site:juniper-house",
        "disposableArchive": True,
        "roots": {
            "root1": {
                "id": "root1",
                "label": "Root 1 (Gate + Driveway clip)",
                "sensor": "sensor:gate",
                "stream": "stream:gate",
                "clipBytes": len(clip1_bytes),
                "clipSha256": sha256_bytes(clip1_bytes),
                "importIdentity": imp1["import_identity"],
                "rootDigest": imp1["import_root"],
                "manifestDigest": imp1["manifest_digest"],
                "authoritySequence": int(imp1["authority_sequence"]),
                "objectCount": len(objs_after_1),
            },
            "root2": {
                "id": "root2",
                "label": "Root 2 (Porch + Entry clip)",
                "sensor": "sensor:porch",
                "stream": "stream:porch",
                "clipBytes": len(clip2_bytes),
                "clipSha256": sha256_bytes(clip2_bytes),
                "importIdentity": imp2["import_identity"],
                "rootDigest": imp2["import_root"],
                "manifestDigest": imp2["manifest_digest"],
                "authoritySequence": int(imp2["authority_sequence"]),
                "objectCount": len(ref2_objs),
                "childObjectCount": len(child2_objs),
                "firstChildDigest": "sha256:" + first_child_hex,
                "firstChildBytes": first_child_bytes,
                "remainingChildCount": len(child2_objs) - 1,
            },
        },
        "stages": [
            {
                "id": "baseline",
                "step": 1,
                "label": "Root 1 committed",
                "shortLabel": "1. Root 1 committed",
                "headline": "Healthy disposable archive holding one audited root.",
                "explanation": (
                    f"All {len(objs_after_1)} objects of Root 1 (Gate and Driveway frames) are staged, verified, "
                    "and linked from one atomic root record in objects/roots/ and the ledger."
                ),
                "doctorFile": "stage-1-doctor.json",
                "doctorExitCode": doc1_rc,
                "queryFile": "stage-1-query.json",
                "verifyRoot1File": "stage-1-verify-root1.json",
                "verifyRoot2File": None,
                "importFile": "root1-import.json",
            },
            {
                "id": "paused",
                "step": 2,
                "label": "Paused after 1st child",
                "shortLabel": "2. Paused mid-write",
                "headline": "Stopped after staging the first child object of Root 2.",
                "explanation": (
                    f"One {first_child_bytes:,}-byte payload object sits verified in objects/spool/objects/, "
                    f"while the remaining {len(child2_objs) - 1} children, manifest body, and root record are absent. "
                    "Readers still verify Root 1 cleanly, while Root 2 is refused because an "
                    "incomplete object set cannot support a visible root."
                ),
                "doctorFile": "stage-2-doctor.json",
                "doctorExitCode": doc2_rc,
                "queryFile": "stage-2-query.json",
                "verifyRoot1File": "stage-2-verify-root1.json",
                "verifyRoot2File": "stage-2-verify-root2.json",
                "importFile": None,
            },
            {
                "id": "resumed",
                "step": 3,
                "label": "Resumed & audited",
                "shortLabel": "3. Resumed archive",
                "headline": "Resuming reuses the staged child and publishes one audited Root 2.",
                "explanation": (
                    "Rerunning fss-file import finds the first child object already verified in "
                    f"the spool, finishes the remaining {len(child2_objs) - 1} children and manifest, then renames "
                    "Root 2 last and commits it to the ledger. Unreferenced objects drop to 0."
                ),
                "doctorFile": "stage-3-doctor.json",
                "doctorExitCode": doc3_rc,
                "queryFile": "stage-3-query.json",
                "verifyRoot1File": "stage-3-verify-root1.json",
                "verifyRoot2File": "stage-3-verify-root2.json",
                "importFile": "root2-import.json",
            },
            {
                "id": "retried",
                "step": 4,
                "label": "Duplicate retry",
                "shortLabel": "4. Idempotent retry",
                "headline": "Retrying the same publication again writes zero duplicate roots.",
                "explanation": (
                    "A repeated import call returns operation=idempotent_existing with the exact "
                    f"same root digest and authority sequence {int(imp2['authority_sequence'])}. The ledger and root set do not grow."
                ),
                "doctorFile": "stage-4-doctor.json",
                "doctorExitCode": doc4_rc,
                "queryFile": "stage-4-query.json",
                "verifyRoot1File": "stage-3-verify-root1.json",
                "verifyRoot2File": "stage-3-verify-root2.json",
                "importFile": "root2-retry.json",
            },
        ],
        "crashMatrixFile": "crash-matrix-publish.json",
    }
    write_json(out / "summary.json", summary)

    files = {
        p.name: sha256_file(p)
        for p in sorted(out.iterdir())
        if p.is_file() and p.name != "replay.json"
    }
    manifest = {
        "schema": "fss.website.archive_pause.v1",
        "binaries": ["fss-file", "fss", "fss-lab"],
        "root1Digest": imp1["import_root"],
        "root2Digest": imp2["import_root"],
        "firstChildDigest": "sha256:" + first_child_hex,
        "files": files,
    }
    write_json(out / "replay.json", manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        type=Path,
        default=WEB / "public/watch/archive-pause",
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
            ["node", str(Path(__file__).with_name("check-archive-pause.mjs")), str(stage)],
            check=True,
        )
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)


if __name__ == "__main__":
    main()
