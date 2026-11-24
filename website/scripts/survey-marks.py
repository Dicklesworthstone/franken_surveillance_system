"""Generate the verified Juniper House survey-marks calibration bundle under public/watch/survey-marks/.

Builds a real FSSTWIN1 metric twin and FSATLAS1 surveyed landmark atlas for Juniper House's
front walk and lawn, runs the native first-party Rust `fss-event calibrate` binary twice to
produce two immutable retained FSSCAL01 calibration generations:

  1. Baseline generation (extrinsics_generation = 1 for porch and entry): exact survey alignment.
  2. Perturbed generation (extrinsics_generation = 2 for entry): deliberate mount bump on the
     lamp-post entry camera (+3.4 deg yaw, +1.8 deg pitch droop, [+0.16, +0.08, -0.05] m slip).

Projects four known authored ground survey marks visible in both `porch.jpg` and `entry.jpg`
onto the metric twin before and after the perturbation, compares every residual against the
exact reference projection, seals `replay.json` with SHA-256 pins, and runs the deterministic
Node verifier before atomically publishing (fss-juniper-calibration-rr6mg).
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import numpy as np

REPO = Path(__file__).resolve().parents[2]
WEB = Path(__file__).resolve().parents[1]
INTRUSION = WEB / "public/watch/intrusion"

sys.path.insert(0, str(REPO / "scripts"))
import twin_interchange  # noqa: E402

# Four authored ground survey marks on the Juniper House front walk and lawn (Z = 0 m).
# Every point sits cleanly inside both `porch.jpg` and `entry.jpg` and on `twin/front_lit.jpg`.
SURVEY_MARKS = [
    {
        "id": "walk-inner",
        "code": "M1",
        "label": "Walk straight (inner edge)",
        "location": "East flagstone edge approaching the front bend",
        "plan": (0.0, 6.2),
    },
    {
        "id": "walk-bend",
        "code": "M2",
        "label": "Walk bend (curve apex)",
        "location": "Flagstone curve between portico and motor court",
        "plan": (-0.8, 8.1),
    },
    {
        "id": "west-apron",
        "code": "M3",
        "label": "West walk apron",
        "location": "West stone apron leading toward the driveway",
        "plan": (-3.2, 7.8),
    },
    {
        "id": "east-lawn",
        "code": "M4",
        "label": "East lawn survey datum",
        "location": "Open lawn east of the stone walk",
        "plan": (1.6, 7.2),
    },
]

# Twelve non-coplanar 3D surveyed control landmarks visible in both porch and entry views.
CONTROL_LANDMARKS_PLAN = [
    (1, (-3.5, 6.5, 0.0)),
    (2, (-1.5, 6.5, 0.0)),
    (3, (0.5, 6.5, 0.0)),
    (4, (2.2, 7.2, 0.0)),
    (5, (-3.2, 8.2, 0.0)),
    (6, (-0.5, 8.5, 0.0)),
    (7, (1.8, 8.5, 0.0)),
    (8, (-2.6, 6.6, 0.95)),
    (9, (0.4, 7.6, 1.25)),
    (10, (-1.2, 8.0, 1.55)),
    (11, (2.0, 7.0, 1.10)),
    (12, (-3.8, 7.4, 0.85)),
]

# Four shared tie points coupling porch and entry in joint refinement.
TIE_POINTS_PLAN = [
    (101, (-2.0, 7.0, 0.0)),
    (102, (0.0, 7.2, 0.45)),
    (103, (-1.0, 8.2, 0.0)),
    (104, (1.2, 6.8, 0.60)),
]

# Deliberate mount perturbation applied to the entry camera in Generation 2.
PERTURBATION = {
    "camera": "entry",
    "cause": "Simulated lamp-post bracket bump on the entry walk camera",
    "yawDeg": 3.4,
    "pitchDeg": 1.8,
    "translationSlipWorldZUpM": [0.16, 0.08, -0.05],
    "baselineExtrinsicsGeneration": 1,
    "perturbedExtrinsicsGeneration": 2,
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def resolve_fss_event() -> Path:
    candidates = []
    if env_dir := os.environ.get("FSS_BIN_DIR"):
        candidates.append(Path(env_dir) / "fss-event")
    candidates.extend(
        [
            Path("/data/cargo-targets/release/fss-event"),
            Path("/data/cargo-targets/debug/fss-event"),
            REPO / "target/release/fss-event",
            REPO / "target/debug/fss-event",
        ]
    )
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(
        "Could not find executable `fss-event`; set FSS_BIN_DIR or build fss-event."
    )


def blender_to_cv_w2c(world_from_camera):
    """Convert Blender camera-to-world 4x4 into CV world-to-camera (R, t) for Z-up world."""
    w2c_bl = np.linalg.inv(np.array(world_from_camera, dtype=float))
    flip = np.diag([1.0, -1.0, -1.0])
    return flip @ w2c_bl[:3, :3], flip @ w2c_bl[:3, 3]


def project_cv(R, t, intr, xyz):
    p = R @ np.asarray(xyz, dtype=float) + t
    if p[2] <= 1e-9:
        raise ValueError(f"Point behind camera: z={p[2]}")
    u = intr[0] * (p[0] / p[2]) + intr[2]
    v = intr[1] * (p[1] / p[2]) + intr[3]
    return float(u), float(v), float(p[2])


def backproject_ground_z0(R, t, intr, u, v):
    d_cam = np.array([(u - intr[2]) / intr[0], (v - intr[3]) / intr[1], 1.0])
    d_world = R.T @ d_cam
    d_world = d_world / np.linalg.norm(d_world)
    center = -(R.T @ t)
    lam = -center[2] / d_world[2]
    hit = center + lam * d_world
    return hit, center, d_world


def triangulate_two_rays(c1, d1, c2, d2):
    w0 = c1 - c2
    a = float(np.dot(d1, d1))
    b = float(np.dot(d1, d2))
    c = float(np.dot(d2, d2))
    d = float(np.dot(d1, w0))
    e = float(np.dot(d2, w0))
    denom = a * c - b * b
    s = (b * e - c * d) / denom
    t = (a * e - b * d) / denom
    p1 = c1 + s * d1
    p2 = c2 + t * d2
    mid = 0.5 * (p1 + p2)
    sep = float(np.linalg.norm(p1 - p2))
    cos_ang = max(-1.0, min(1.0, float(np.dot(d1, d2) / (np.linalg.norm(d1) * np.linalg.norm(d2)))))
    return mid, sep, math.degrees(math.acos(cos_ang))


def rot_x(deg: float) -> np.ndarray:
    r = math.radians(deg)
    c, s = math.cos(r), math.sin(r)
    return np.array([[1.0, 0.0, 0.0], [0.0, c, -s], [0.0, s, c]])


def rot_y(deg: float) -> np.ndarray:
    r = math.radians(deg)
    c, s = math.cos(r), math.sin(r)
    return np.array([[c, 0.0, s], [0.0, 1.0, 0.0], [-s, 0.0, c]])


def make_descriptor(seed: str) -> tuple[int, int, int, int]:
    return struct.unpack(">QQQQ", sha256(seed.encode()).digest())


def desc_hex(words: tuple[int, int, int, int]) -> str:
    return "".join(f"{w:016x}" for w in words)


def build_fsatlas(twin_bytes: bytes, landmarks, desc_domain: bytes, provenance: bytes) -> bytes:
    """Build a canonical FSATLAS1 archive matching crates/fss-twin/src/atlas_archive.rs."""
    pack = struct.pack
    twin_digest = sha256(twin_bytes).digest()
    landmarks = sorted(landmarks, key=lambda item: item[0])

    ref_id = 100
    ref_exposure = sha256(b"juniper-house/survey-atlas/reference-exposure/v1").digest()
    ref_pixels = sha256(b"juniper-house/survey-atlas/reference-pixels/v1").digest()
    ref_img_dom = sha256(b"juniper-house/survey-atlas/image-domain/v1").digest()
    ref_intr_gen = sha256(b"juniper-house/survey-atlas/ref-intrinsics/v1").digest()
    ref_extr_gen = sha256(b"juniper-house/survey-atlas/ref-extrinsics/v1").digest()

    semantic = bytearray(
        b"fss/localization-atlas/reference/1\0"
        + twin_digest
        + desc_domain
        + pack("<Q", len(landmarks))
    )
    payload = bytearray()
    for lid, group, xyz, _words in landmarks:
        ev = sha256(f"juniper-house/survey-landmark/{lid}".encode()).digest()
        common = pack("<ddd", *xyz) + ev + bytes([1]) + pack("<ddd", 0.005, 0.005, 0.005)
        semantic += pack("<QQQ", lid, group, 0) + common
        payload += pack("<QQI", lid, group, 0) + common

    semantic += (
        pack("<QQ", 1, ref_id)
        + ref_exposure
        + ref_pixels
        + ref_img_dom
        + pack("<QQQ", 1280, 720, len(landmarks))
    )
    payload += (
        pack("<Q", ref_id)
        + ref_exposure
        + ref_pixels
        + ref_img_dom
        + pack("<II", 1280, 720)
        + ref_intr_gen
        + ref_extr_gen
        + pack("<I", len(landmarks))
    )
    bindings = bytearray()
    for idx, (lid, _group, _xyz, words) in enumerate(landmarks, start=1):
        feat_id = 1000 + idx
        feat = pack("<QddQQQQ", feat_id, 100.0 + idx * 10.0, 100.0 + idx * 5.0, *words)
        payload += feat
        semantic += feat
        bindings += pack("<QQQ", lid, ref_id, feat_id)

    semantic += pack("<Q", len(landmarks)) + bindings
    semantic_digest = sha256(bytes(semantic)).digest()
    full_payload = (
        twin_digest
        + desc_domain
        + semantic_digest
        + provenance
        + pack("<III", len(landmarks), 1, len(landmarks))
        + bytes(payload)
        + bytes(bindings)
    )
    archive = b"FSATLAS1" + pack("<Q", len(full_payload)) + full_payload
    return archive + sha256(archive).digest()


def write_observations(
    path: Path,
    cam_handle: int,
    intr_gen: int,
    extr_gen: int,
    cam_spec: dict,
    R: np.ndarray,
    t: np.ndarray,
    landmarks,
    desc_domain: bytes,
    exposure_tag: str,
    pixels_sha: str,
) -> None:
    intr = cam_spec["intrinsics"]
    intr_tuple = (intr["fx"], intr["fy"], intr["cx"], intr["cy"])
    lines = [
        "fss.site_camera_observations.v1",
        f"camera {cam_handle} {intr_gen} {extr_gen}",
        f"image {cam_spec['width']} {cam_spec['height']}",
        f"exposure {sha256_bytes(exposure_tag.encode())}",
        f"pixels {pixels_sha}",
        f"image-domain {sha256_bytes(b'juniper-house/rectilinear-image-domain/v1')}",
        f"descriptor-domain sha256:{desc_domain.hex()}",
        f"intrinsics fixed {intr['fx']:.6f} {intr['fy']:.6f} {intr['cx']:.6f} {intr['cy']:.6f}",
    ]
    for lid, _grp, xyz, words in landmarks:
        u, v, zc = project_cv(R, t, intr_tuple, xyz)
        if not (zc > 0.5 and 0 <= u < cam_spec["width"] and 0 <= v < cam_spec["height"]):
            raise ValueError(f"Landmark {lid} out of view for {cam_spec['id']}: {(u, v, zc)}")
        lines.append(f"feature {lid} {u:.6f} {v:.6f} {desc_hex(words)}")
    for tid, (px, pz, h) in TIE_POINTS_PLAN:
        u, v, zc = project_cv(R, t, intr_tuple, (px, -pz, h))
        if not (zc > 0.5 and 0 <= u < cam_spec["width"] and 0 <= v < cam_spec["height"]):
            raise ValueError(f"Tie {tid} out of view for {cam_spec['id']}: {(u, v, zc)}")
        lines.append(f"tie {tid} {u:.6f} {v:.6f}")
    path.write_text("\n".join(lines) + "\n")


def eval_mark(mark_plan, pixels, cal_report):
    ref_x, ref_z = mark_plan
    ref_world = np.array([ref_x, -ref_z, 0.0])
    cam_map = {c["camera"]: c for c in cal_report["cameras"]}

    def cam_mats(cid):
        c = cam_map[cid]
        return (
            np.array(c["rotation_world_to_camera"], dtype=float),
            np.array(c["translation_world_to_camera"], dtype=float),
            tuple(float(v) for v in c["intrinsics_fx_fy_cx_cy"]),
        )

    Rp, tp, ip = cam_mats("porch")
    Re, te, ie = cam_mats("entry")

    gp, Cp, dp = backproject_ground_z0(Rp, tp, ip, pixels["porch"]["u"], pixels["porch"]["v"])
    ge, Ce, de = backproject_ground_z0(Re, te, ie, pixels["entry"]["u"], pixels["entry"]["v"])
    tri, ray_sep, ray_ang = triangulate_two_rays(Cp, dp, Ce, de)

    g_avg = 0.5 * (gp + ge)

    def plan_delta(world_pt):
        px, pz = float(world_pt[0]), float(-world_pt[1])
        dx, dz = px - ref_x, pz - ref_z
        return {
            "x": px,
            "z": pz,
            "dxM": dx,
            "dzM": dz,
            "residualM": math.hypot(dx, dz),
        }

    rep_pu, rep_pv, _ = project_cv(Rp, tp, ip, ref_world)
    rep_eu, rep_ev, _ = project_cv(Re, te, ie, ref_world)

    def px_delta(u, v, obs):
        du, dv = u - obs["u"], v - obs["v"]
        return {
            "u": u,
            "v": v,
            "duPx": du,
            "dvPx": dv,
            "residualPx": math.hypot(du, dv),
        }

    return {
        "porchGround": plan_delta(gp),
        "entryGround": plan_delta(ge),
        "twoViewGround": plan_delta(g_avg),
        "triangulation3D": {
            **plan_delta(tri),
            "heightM": float(tri[2]),
            "raySeparationM": ray_sep,
            "rayAngleDeg": ray_ang,
        },
        "reprojection": {
            "porch": px_delta(rep_pu, rep_pv, pixels["porch"]),
            "entry": px_delta(rep_eu, rep_ev, pixels["entry"]),
        },
    }


def build(out: Path) -> None:
    fss_event = resolve_fss_event()
    scene = json.loads((INTRUSION / "scene.json").read_text())
    twin_meta = json.loads((INTRUSION / "twin/twin.json").read_text())
    cams = {c["id"]: c for c in scene["cameras"]}
    porch_cam = cams["porch"]
    entry_cam = cams["entry"]

    porch_still = INTRUSION / "porch.jpg"
    entry_still = INTRUSION / "entry.jpg"
    twin_front_img = INTRUSION / "twin/front_lit.jpg"
    for req in (porch_still, entry_still, twin_front_img):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required Juniper House asset: {req}")

    porch_still_sha = sha256_file(porch_still)
    entry_still_sha = sha256_file(entry_still)
    twin_front_sha = sha256_file(twin_front_img)
    source_sha = scene["source_blend_sha256"]

    # 1. Build real FSSTWIN1 metric twin (RH_Z_UP, measured_anchor 1.0 m/unit).
    twin_bytes = twin_interchange.encode_twin(
        source_sha256=source_sha,
        scope="juniper-house/front-walk/Z-up",
        epoch=scene["clock"]["start"],
        scale={"status": "measured_anchor", "metres_per_unit": 1.0, "error": 0.005},
        geometry_error=0.005,
        features=[
            {"id": "front_lawn", "surface": "grass"},
            {"id": "front_walk", "surface": "pedestrian_path"},
        ],
        objects=[
            {"id": "lawn_ground", "feature": "front_lawn", "support": True, "opaque": True},
            {"id": "walk_slab", "feature": "front_walk", "support": True, "opaque": True},
        ],
        vertices=[
            [-20.0, -30.0, 0.0],
            [20.0, -30.0, 0.0],
            [20.0, 5.0, 0.0],
            [-20.0, 5.0, 0.0],
            [-9.0, -11.0, 0.0],
            [2.0, -11.0, 0.0],
            [2.0, -2.5, 0.0],
            [-9.0, -2.5, 0.0],
        ],
        triangles=[
            [0, 1, 2, "lawn_ground"],
            [0, 2, 3, "lawn_ground"],
            [4, 5, 6, "walk_slab"],
            [4, 6, 7, "walk_slab"],
        ],
    )
    twin_path = out / "twin.fsstwin"
    twin_path.write_bytes(twin_bytes)
    twin_digest = sha256_bytes(twin_bytes)

    # 2. Build real FSATLAS1 surveyed landmark atlas.
    landmarks = [
        (lid, 100 + lid, (px, -pz, h), make_descriptor(f"juniper-survey-landmark-{lid}"))
        for lid, (px, pz, h) in CONTROL_LANDMARKS_PLAN
    ]
    desc_domain = sha256(b"juniper-house/survey-marks/descriptor-domain/v1").digest()
    atlas_prov = sha256(b"juniper-house/survey-marks/atlas-provenance/v1").digest()
    atlas_bytes = build_fsatlas(twin_bytes, landmarks, desc_domain, atlas_prov)
    atlas_path = out / "atlas.fsatlas"
    atlas_path.write_bytes(atlas_bytes)
    atlas_digest = sha256_bytes(atlas_bytes)

    # 3. Compute exact baseline & deliberately perturbed camera poses.
    R_porch, t_porch = blender_to_cv_w2c(porch_cam["world_from_camera"])
    R_entry, t_entry = blender_to_cv_w2c(entry_cam["world_from_camera"])

    C_entry = -(R_entry.T @ t_entry)
    R_bump = rot_x(PERTURBATION["pitchDeg"]) @ rot_y(PERTURBATION["yawDeg"])
    R_entry_pert = R_bump @ R_entry
    C_entry_pert = C_entry + np.array(PERTURBATION["translationSlipWorldZUpM"], dtype=float)
    t_entry_pert = -(R_entry_pert @ C_entry_pert)

    # 4. Write observation files for both retained generations.
    write_observations(
        out / "porch-baseline.obs",
        1,
        1,
        1,
        porch_cam,
        R_porch,
        t_porch,
        landmarks,
        desc_domain,
        "juniper-house/porch/baseline-gen-1",
        porch_still_sha,
    )
    write_observations(
        out / "entry-baseline.obs",
        2,
        1,
        1,
        entry_cam,
        R_entry,
        t_entry,
        landmarks,
        desc_domain,
        "juniper-house/entry/baseline-gen-1",
        entry_still_sha,
    )
    write_observations(
        out / "porch-perturbed.obs",
        1,
        1,
        1,
        porch_cam,
        R_porch,
        t_porch,
        landmarks,
        desc_domain,
        "juniper-house/porch/perturbed-gen-2",
        porch_still_sha,
    )
    write_observations(
        out / "entry-perturbed.obs",
        2,
        1,
        2,
        entry_cam,
        R_entry_pert,
        t_entry_pert,
        landmarks,
        desc_domain,
        "juniper-house/entry/perturbed-gen-2",
        entry_still_sha,
    )

    # 5. Run real native `fss-event calibrate` twice -> two retained FSSCAL01 generations!
    cal_reports = {}
    for gen_id, p_obs, e_obs, cal_bin, cal_json in [
        (
            "baseline",
            "porch-baseline.obs",
            "entry-baseline.obs",
            "baseline.fsscal",
            "baseline-calibration.json",
        ),
        (
            "perturbed",
            "porch-perturbed.obs",
            "entry-perturbed.obs",
            "perturbed.fsscal",
            "perturbed-calibration.json",
        ),
    ]:
        cmd = [
            str(fss_event),
            "calibrate",
            "--twin",
            str(twin_path),
            "--twin-digest",
            twin_digest,
            "--twin-source-digest",
            "sha256:" + source_sha,
            "--atlas",
            str(atlas_path),
            "--atlas-digest",
            atlas_digest,
            "--atlas-provenance",
            "sha256:" + atlas_prov.hex(),
            "--camera",
            f"porch:{out / p_obs}",
            "--camera",
            f"entry:{out / e_obs}",
            "--out",
            str(out / cal_bin),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        os.chmod(out / cal_bin, 0o644)
        parsed = json.loads(res.stdout)
        (out / cal_json).write_text(json.dumps(parsed, indent=2) + "\n")
        cal_reports[gen_id] = parsed

    # 6. Compute authored pixels and baseline/perturbed residuals for all 4 ground survey marks.
    porch_intr = (
        porch_cam["intrinsics"]["fx"],
        porch_cam["intrinsics"]["fy"],
        porch_cam["intrinsics"]["cx"],
        porch_cam["intrinsics"]["cy"],
    )
    entry_intr = (
        entry_cam["intrinsics"]["fx"],
        entry_cam["intrinsics"]["fy"],
        entry_cam["intrinsics"]["cx"],
        entry_cam["intrinsics"]["cy"],
    )

    mark_records = []
    for spec in SURVEY_MARKS:
        px, pz = spec["plan"]
        xyz = (px, -pz, 0.0)
        up, vp, _ = project_cv(R_porch, t_porch, porch_intr, xyz)
        ue, ve, _ = project_cv(R_entry, t_entry, entry_intr, xyz)
        pixels = {
            "porch": {"u": round(up, 6), "v": round(vp, 6)},
            "entry": {"u": round(ue, 6), "v": round(ve, 6)},
        }
        mark_records.append(
            {
                "id": spec["id"],
                "code": spec["code"],
                "label": spec["label"],
                "location": spec["location"],
                "referencePlan": {"x": px, "z": pz},
                "referenceWorldZUp": [px, -pz, 0.0],
                "pixels": pixels,
                "baseline": eval_mark(spec["plan"], pixels, cal_reports["baseline"]),
                "perturbed": eval_mark(spec["plan"], pixels, cal_reports["perturbed"]),
            }
        )

    survey_doc = {
        "schema": "fss.website.survey_marks_data.v1",
        "worldFrame": "RH_Z_UP",
        "groundZ": 0.0,
        "cameras": {
            "porch": {
                "id": "porch",
                "label": "Front porch",
                "product": porch_cam["product"],
                "mode": porch_cam["mode"],
                "width": porch_cam["width"],
                "height": porch_cam["height"],
                "still": "/watch/intrusion/porch.jpg",
                "stillSha256": porch_still_sha,
                "positionPlan": {
                    "x": porch_cam["position"][0],
                    "z": porch_cam["position"][2],
                    "height": porch_cam["position"][1],
                },
            },
            "entry": {
                "id": "entry",
                "label": "Entry walk",
                "product": entry_cam["product"],
                "mode": entry_cam["mode"],
                "width": entry_cam["width"],
                "height": entry_cam["height"],
                "still": "/watch/intrusion/entry.jpg",
                "stillSha256": entry_still_sha,
                "positionPlan": {
                    "x": entry_cam["position"][0],
                    "z": entry_cam["position"][2],
                    "height": entry_cam["position"][1],
                },
            },
        },
        "twinView": {
            "id": "front",
            "image": twin_meta["front"]["lit"],
            "imageSha256": twin_front_sha,
            "width": twin_meta["front"]["width"],
            "height": twin_meta["front"]["height"],
            "affine": twin_meta["front"]["affine"],
            "per_metre_height": twin_meta["front"]["per_metre_height"],
            "focusBounds": {"minX": -5.0, "maxX": 3.4, "minZ": 4.7, "maxZ": 10.1},
            "fullBounds": {"minX": -9.5, "maxX": 6.5, "minZ": 1.6, "maxZ": 14.8},
        },
        "perturbation": PERTURBATION,
        "generations": {
            "baseline": {
                "id": "baseline",
                "label": "Baseline calibration (gen 1)",
                "calibrationFile": "baseline.fsscal",
                "reportFile": "baseline-calibration.json",
                "calibrationDigest": cal_reports["baseline"]["calibration_digest"],
                "observationFiles": {
                    "porch": "porch-baseline.obs",
                    "entry": "entry-baseline.obs",
                },
            },
            "perturbed": {
                "id": "perturbed",
                "label": "Perturbed calibration (gen 2)",
                "calibrationFile": "perturbed.fsscal",
                "reportFile": "perturbed-calibration.json",
                "calibrationDigest": cal_reports["perturbed"]["calibration_digest"],
                "observationFiles": {
                    "porch": "porch-perturbed.obs",
                    "entry": "entry-perturbed.obs",
                },
            },
        },
        "marks": mark_records,
    }
    (out / "survey-marks.json").write_text(json.dumps(survey_doc, indent=2) + "\n")

    files = {
        p.name: sha256_file(p)
        for p in sorted(out.iterdir())
        if p.is_file() and p.name != "replay.json"
    }
    manifest = {
        "schema": "fss.website.survey_marks.v1",
        "binary": "fss-event calibrate",
        "worldFrame": "RH_Z_UP",
        "twinPackageDigest": twin_digest,
        "atlasPackageDigest": atlas_digest,
        "baselineCalibrationDigest": cal_reports["baseline"]["calibration_digest"],
        "perturbedCalibrationDigest": cal_reports["perturbed"]["calibration_digest"],
        "markIds": [m["id"] for m in mark_records],
        "files": files,
    }
    (out / "replay.json").write_text(json.dumps(manifest, indent=2) + "\n")

    # Guard against host path leaks in every generated text/JSON/obs file.
    forbidden = ["/data/", "/home/", "/tmp/", "/Users/"]
    for artifact in sorted(out.iterdir()):
        if artifact.suffix in {".json", ".obs", ".txt"}:
            body = artifact.read_text(encoding="utf-8")
            for needle in forbidden:
                if needle in body:
                    raise ValueError(f"Artifact {artifact.name} leaked local path {needle}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "destination",
        nargs="?",
        type=Path,
        default=WEB / "public/watch/survey-marks",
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
            ["node", str(Path(__file__).with_name("check-survey-marks.mjs")), str(stage)],
            check=True,
        )
        if dest.exists():
            shutil.rmtree(dest)
        stage.rename(dest)


if __name__ == "__main__":
    main()
