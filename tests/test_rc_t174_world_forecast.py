"""RC-T174. Exercise both installed world-forecast paths on bounded synthetic inputs.

FSS_BIN names the installed fss. No calibration, camera rights or live result
are inferred from this authored geometry. Use FSS_RC_T174_TRACE=1 for JSONL.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
STEREO = ROOT / "website/public/stereo"
SCHEMA = "fss.scene_world_forecast_report.v1"


def digest(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def strip_inputs(count, *, category="unknown", last_x=2.5, contact=True, disconnected=False):
    """Each rectangle is one destination. The last grass strip sorts last.

    The two measured contacts have one nominal support each. A person gets a
    second, neutral route to each feature. All classes retain one stop.
    """
    def text(value):
        raw = value.encode()
        return struct.pack("<H", len(raw)) + raw

    scene = b"synthetic:rc-t174:strip"
    body = bytearray(hashlib.sha256(scene).digest() + text("strip") + text("epoch_1"))
    edges = count + 1 + int(disconnected)
    body += struct.pack("<BdddIIII", 0, 0, -1, -1, count, count, 2 * edges, 2 * count)
    for i in range(count):
        body += text(f"surface_{i:03}") + bytes([2 if i == count - 1 else 1])
    for i in range(count):
        body += text(f"support_{i:03}") + struct.pack("<IBB", i, 1, 0)
    for y in [0, 3]:
        for i in range(edges):
            body += struct.pack("<ddd", 3 * i, y, 0)
    for i in range(count):
        x = i + int(disconnected and i == count - 1)
        body += struct.pack("<IIII", x, x + 1, x + 1 + edges, i)
        body += struct.pack("<IIII", x, x + 1 + edges, x + edges, i)
    twin = b"FSSTWIN1" + struct.pack("<Q", len(body)) + body
    twin += hashlib.sha256(twin).digest()

    cameras = [
        dict(camera=cam, calibration=1, image_domain=1, clock=11, privacy_domain=9,
             validity_ns=[0, 20_000_000_000], source_object_id=f"overhead_{cam}",
             status="authored_nominal", error=None, image_model="undistorted_pinhole",
             world_to_camera=dict(rotation=[[1, 0, 0], [0, -1, 0], [0, 0, -1]],
                                  translation=[-center, 1.5, 6]),
             intrinsics=dict(width=640, height=480, fx=600, fy=600, cx=320, cy=240))
        for cam, center in [(1, 1.5), (2, 7.5)]
    ]
    rig = encode(dict(schema="fss.scene_camera_rig.v1", source_scene_digest=digest(scene),
                      twin_digest=digest(twin), geometry_basis=dict(property=7, revision=2),
                      coordinate_frame="RH_Z_UP", evaluation_scope="strip", cameras=cameras))
    observations = []
    for i, x in enumerate([1.0, last_x], start=1):
        pixel = [320 + 100 * (x - 1.5), 240]
        row = dict(camera=1, exposure=i, image_domain=1, capture_min_ns=i * 10**9,
                   capture_max_ns=i * 10**9, pixel_min=pixel, pixel_max=pixel, visible_contact=contact)
        observations.append(dict(row, evidence_digest=digest(encode(row))))
    query = dict(schema="fss.scene_world_forecast_query.v1", rig_sha256=digest(rig), clock=11,
                 track=77, epoch=1, horizon_ns=10_000_000_000, movement_class=category,
                 person_path_multiplier=3, retain_without_preference=True,
                 sample_period_ns=250_000_000, observations=observations)
    return twin, rig, encode(query)


def stereo_inputs():
    mesh = (STEREO / "floor.fsstwin").read_bytes()
    rig = (STEREO / "rig.json").read_bytes()
    observations = []
    for frame in (24, 28):
        query = json.loads((STEREO / f"query-{frame}.json").read_bytes())
        row = query["hypotheses"][0]["observations"][0]
        item = {key: row[key] for key in (
            "evidence_digest", "camera", "exposure", "image_domain",
            "pixel_min", "pixel_max", "visible_contact")}
        item["capture_min_ns"], item["capture_max_ns"] = row["capture_ns"]
        observations.append(item)
    query = dict(schema="fss.scene_world_forecast_query.v1", rig_sha256=digest(rig), clock=1,
                 track=1, epoch=1, horizon_ns=2_000_000_000, movement_class="unknown",
                 sample_period_ns=100_000_000, observations=observations)
    return mesh, rig, encode(query)


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON member")
    return obj


class InstalledForecast(unittest.TestCase):
    """Check both transports, publication, identity, coverage and mass."""

    @classmethod
    def setUpClass(cls):
        installed = Path(os.environ["FSS_BIN"]).absolute()
        suffix = ".exe" if os.name == "nt" else ""
        if installed.name != "fss" + suffix:
            raise ValueError("FSS_BIN must name the installed fss")
        direct = installed.with_name("fss-scene-fuse" + suffix)
        cls.commands = [[direct], [installed, "fuse", "scene"]]
        cls.hashes = {cmd[0]: digest(cmd[0].read_bytes()) for cmd in cls.commands}

    def run_once(self, command, files, work, expected, occupied):
        unified = len(command) > 1
        with tempfile.TemporaryDirectory(prefix="t174-") as folder:
            root = Path(folder)
            original = dict(zip(("mesh", "rig", "query"), files, strict=True))
            if occupied:
                original["report"] = b"already published\n"
            for name, raw in original.items():
                (root / name).write_bytes(raw)
            args = [*command, "world-forecast", "--twin", "mesh", "--rig", "rig",
                    "--observations", "query", "--report-out", "report",
                    "--work-units", str(work)]
            if unified:
                args.append("--json")
            start = time.monotonic_ns()
            result = subprocess.run(args, cwd=root, timeout=45, stdin=subprocess.DEVNULL,
                                    capture_output=True, check=False, env={"PATH": str(root)})
            elapsed = time.monotonic_ns() - start
            contents = {p.name: p.read_bytes() for p in root.iterdir()}
            primary, other = result.stdout, result.stderr
            if not unified and result.returncode != 0:
                primary, other = other, primary
            parsed = json.loads(primary, object_pairs_hook=unique)
            if os.environ.get("FSS_RC_T174_TRACE") == "1":
                print(json.dumps(dict(
                    case=self.id(), tool=command[0].name, binary=self.hashes[command[0]],
                    input_digests=[digest(raw) for raw in files],
                    input_bytes=sum(map(len, files)), work=work, elapsed_ns=elapsed,
                    exit_code=result.returncode, stdout_bytes=len(result.stdout),
                    stderr_bytes=len(result.stderr), output_digest=digest(primary),
                    refusal=parsed.get("code"), occupied=occupied,
                    report_created="report" in contents and not occupied,
                    report_bytes=len(contents.get("report", b"")),
                    original_preserved=all(contents.get(k) == v for k, v in original.items())
                ), sort_keys=True), flush=True)
            self.assertEqual(result.returncode, 2 if expected else 0, primary[:190])
            self.assertEqual(other, b"")
            if expected:
                self.assertEqual(set(parsed), {"schema", "outcome", "code", "detail"})
                self.assertEqual(parsed["schema"], "fss.scene_fusion_error.v1")
                self.assertEqual(parsed["outcome"], "refused")
                self.assertEqual(parsed["code"], f"ERR-SCENE-FUSION-{expected}-001")
                self.assertTrue(parsed["detail"])
                self.assertEqual(contents, original)
            else:
                self.assertEqual(contents, dict(original, report=primary))
                self.assertEqual(set(parsed), {"schema", "report", "report_digest"})
                self.assertEqual(parsed["schema"], SCHEMA)
                self.assertEqual(parsed["report"]["schema"], SCHEMA)
                self.assertTrue(primary.endswith(b"}\n"))
                body = primary.split(b',"report":', 1)[1][:-2]
                self.assertEqual(parsed["report_digest"], digest(SCHEMA.encode() + b"\0" + body))
                self.assertEqual(json.loads(body), parsed["report"])
                basis = parsed["report"]["basis"]
                for key, raw in zip(("twin_digest", "rig_digest", "query_digest"), files, strict=True):
                    self.assertEqual(basis[key], digest(raw))
                observations = json.loads(files[2])["observations"]
                self.assertEqual([r["evidence_digest"] for r in parsed["report"]["track_receipts"]],
                                 [r["evidence_digest"] for r in observations])
            return primary

    def forecast(self, files, *, expected=None, occupied=False, work=1_000_000_000, pin=None):
        replies = [self.run_once(cmd, files, work, expected, occupied) for cmd in self.commands]
        self.assertEqual(replies[0], replies[1])
        if pin:
            self.assertEqual(digest(replies[0]), "sha256:" + pin)
        if not expected:
            return json.loads(replies[0])["report"]
        return json.loads(replies[0])["detail"]

    def check_mass(self, report, moving, stops):
        handoff = report["handoff_forecast"]
        routes = handoff["routes"]
        self.assertEqual(len(routes), moving + stops)
        self.assertEqual([r["route"] for r in routes], list(range(1, moving + stops + 1)))
        self.assertTrue(all(r["mass"] > 0 for r in routes))
        self.assertEqual(sum(r["mass"] for r in routes), handoff["total_mass"])
        self.assertEqual(len(report["motion_modes"]), stops)
        for stop in routes[moving:]:
            self.assertTrue(stop["protected"])
            self.assertEqual(stop["mass"], 350)
            self.assertEqual(stop["next"]["outcome"], "no_modeled_observation")
        for key in ("no_modeled_observation", "indeterminate"):
            mass = sum(r["mass"] for r in routes if r["next"]["outcome"] == key)
            self.assertEqual(mass, handoff[key + "_mass"])
        self.assertEqual(handoff["total_mass"], handoff["no_modeled_observation_mass"]
                         + handoff["indeterminate_mass"]
                         + sum(r["mass"] for r in routes if r["next"]["outcome"] == "predicted"))
        return handoff


class WorldForecast(InstalledForecast):
    def test_limit_and_last_off_path_route(self):
        # Earlier valid output on a5dacd873, including a final stop at slot 64.
        report = self.forecast(strip_inputs(63),
                               pin="29c75be235891ab3e76e22186b8c059023f94b681433998189df54161b9320a9")
        handoff = self.check_mass(report, 63, 1)
        self.assertTrue(all(row["protected"] for row in handoff["routes"]))
        self.assertEqual(report["route_frontier"]["routes"][-1]["destination_feature"], "surface_062")
        self.assertFalse(report["route_frontier"]["routes"][-1]["all_pedestrian"])
        self.assertTrue(handoff["routes"][-2]["protected"])

    def test_refuse_overflow_before_publication(self):
        for count, category in [(64, "unknown"), (32, "person"), (65, "other_animal"), (75, "bear")]:
            for occupied in (False, True):
                with self.subTest(count=count, category=category, occupied=occupied):
                    # Destination preflight precedes all reads and route work.
                    detail = self.forecast(strip_inputs(count, category=category),
                                           expected="OUTPUT" if occupied else "LIMIT", occupied=occupied)
                    if occupied:
                        self.assertEqual(detail, "report output already exists")
                        continue
                    # The longest route reaches the 256-point navigation cap
                    # before motion assembly. Shorter paths exceed 64 branches.
                    self.assertIn("navigation" if count == 75 else "stops", detail)

    def test_motion_and_person_preference(self):
        fast = self.forecast(strip_inputs(3, category="person"),
                             pin="9fe392b0a122d2b9c7c7c3bf0c157b7c4eb5a68c079592a43d2a88322e145f54")
        slow = self.forecast(strip_inputs(3, category="person", last_x=2.0))
        for report, arrival in ((fast, 4_750_000_000), (slow, 6_000_000_000)):
            handoff = self.check_mass(report, 6, 1)
            self.assertEqual([row["protected"] for row in handoff["routes"]],
                             [False, True, False, True, True, True, True])
            self.assertEqual([row["kind"] for row in report["route_frontier"]["routes"]],
                             ["preferred", "without_path_preference"] * 3)
            camera, = handoff["next_cameras"]
            self.assertEqual(camera["camera"], 2)
            self.assertEqual(camera["earliest_capture_ns"], arrival)
            self.assertEqual(camera["protected_support_mass"], camera["heuristic_support_mass"])
        self.assertNotEqual(fast["motion_modes"], slow["motion_modes"])

    def test_disconnected_and_unobserved(self):
        lost = self.forecast(strip_inputs(3, category="person", disconnected=True))
        self.assertEqual([row["found"] for row in lost["route_frontier"]["routes"]],
                         [True] * 4 + [False] * 2)
        handoff = self.check_mass(lost, 4, 1)
        self.assertEqual(handoff["next_cameras"], [])
        self.assertEqual(handoff["no_modeled_observation_mass"], handoff["total_mass"])
        unknown = self.forecast(strip_inputs(3, contact=False))
        self.assertEqual([row["disposition"] for row in unknown["track_receipts"]],
                         ["contact_unavailable"] * 2)
        self.assertEqual(unknown["motion_modes"], [])
        self.assertEqual(unknown["route_frontier"]["routes"], [])
        self.assertIsNone(unknown["handoff_forecast"])

    def test_missing_evidence_wrong_type_and_budget(self):
        mesh, rig, raw = strip_inputs(3)
        missing = json.loads(raw)
        del missing["observations"][1]["evidence_digest"]
        self.forecast((mesh, rig, encode(missing)), expected="INPUT")
        self.forecast((mesh, rig, raw), work=1, expected="TWIN")
        self.forecast((mesh, rig, raw), occupied=True, expected="OUTPUT")
        for wrong in (0, None, "false"):
            malformed = dict(json.loads(raw), retain_without_preference=wrong)
            self.forecast((mesh, rig, encode(malformed)), expected="INPUT")

    def test_public_stereo_frames(self):
        report = self.forecast(stereo_inputs())
        handoff = self.check_mass(report, 1, 1)
        self.assertEqual(handoff["next_cameras"], [])
        self.assertEqual(handoff["no_modeled_observation_mass"], handoff["total_mass"])
        self.assertEqual(handoff["reference_ns"], 1_166_666_667)


if __name__ == "__main__":
    unittest.main()
