"""RC-T90 installed mesh compiler to world forecast. Run from the repository with
FSS_BIN=/absolute/path/to/fss python3 -B -m unittest tests.test_rc_t90_mesh_compile.
Only local synthetic fixtures are used. Set FSS_RC_T90_TRACE=1 for JSONL.
"""

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import unittest

from scripts.json_instance_validate import InstanceValidator
from scripts.twin_interchange import encode_twin
from tests.test_rc_t174_world_forecast import digest, encode, strip_inputs, unique


ROOT = Path(__file__).resolve().parents[1]
OBJ = b"# asymmetric\nv -0 0 0\nv 5 0 0\nv 5 3 0\nv 0 3 0\nf -4 -3 -2 -1\n"
OBJ_Y = b"v 0 0 0\nv 5 0 0\nv 5 0 -3\nv 0 0 -3\nf 1 2 3\nf 1 3 4\n"
ROLE = ["--object", "ground", "--feature", "walk", "--epoch", "epoch-7",
        "--surface", "pedestrian_path", "--support", "true", "--opaque", "true"]
OUTPUT = "published.fsstwin"
BASIS = {"z": (1, 0, 0, 0, 1, 0, 0, 0, 1), "y": (1, 0, 0, 0, 0, -1, 0, 1, 0)}


def glb():
    # Separate views, nonzero accessor offset, padded stride and unsigned short indices.
    indices = struct.pack("<8H", 99, 99, 0, 1, 2, 0, 2, 3)
    raw = indices + struct.pack("<16f", 0, 0, 0, 9, 5, 0, 0, 9, 5, 0, -3, 9, 0, 0, -3, 9)
    metadata = encode(dict(
        asset={"version": "2.0"}, meshes=[dict(primitives=[dict(attributes={"POSITION": 1}, indices=0)])],
        buffers=[dict(byteLength=len(raw))], bufferViews=[
            dict(buffer=0, byteLength=16), dict(buffer=0, byteOffset=16, byteLength=64, byteStride=16)],
        accessors=[dict(bufferView=0, byteOffset=4, componentType=5123, count=6, type="SCALAR"),
                   dict(bufferView=1, componentType=5126, count=4, type="VEC3", min=[0, 0, -3], max=[5, 0, 0])]))
    metadata += b" " * (-len(metadata) % 4)
    return (struct.pack("<4sIII4s", b"glTF", 2, 28 + len(metadata) + len(raw), len(metadata), b"JSON")
            + metadata + struct.pack("<I4s", len(raw), b"BIN\0") + raw)


def scope(up):
    return "single-mesh/v1/RH_Z_UP/" + digest(struct.pack("<9d", *BASIS[up]))


def oracle(source, up, role=True):
    return encode_twin(
        source_sha256=digest(source)[7:], scope=scope(up), epoch="epoch-7" if role else "unknown",
        scale={"status": "estimated", "metres_per_unit": 1, "error": None} if role else {"status": "relative"},
        geometry_error=None,
        features=[dict(id="walk", surface="pedestrian_path") if role else dict(id="unclassified", surface="unknown")],
        objects=[dict(id="ground" if role else "mesh", feature="walk" if role else "unclassified",
                      support=role, opaque=role)],
        vertices=[[0., 0., 0.], [5., 0., 0.], [5., 3., 0.], [0., 3., 0.]],
        triangles=[[0, 1, 2, "ground" if role else "mesh"], [0, 2, 3, "ground" if role else "mesh"]])


class InstalledMesh(unittest.TestCase):
    """Run every case using the repository's standard-library-only offline reader."""

    @classmethod
    def setUpClass(cls):
        cls.binary = Path(os.environ["FSS_BIN"]).absolute()
        cls.pin = digest(cls.binary.read_bytes())
        cls.schema_name = "twin_compile.v1.json"
        cls.schema = json.loads((ROOT / "schemas" / cls.schema_name).read_bytes(), object_pairs_hook=unique)
        cls.reader = InstanceValidator(ROOT / "schemas")

    def check_report(self, reply):
        self.reader.validate(self.schema, reply, self.schema_name)

    def invoke(self, folder, args, expected=0):
        start = time.monotonic_ns()
        result = subprocess.run([self.binary, *args, "--json"], cwd=folder, timeout=30,
                                env={"PATH": str(folder)}, capture_output=True, stdin=subprocess.DEVNULL)
        elapsed = time.monotonic_ns() - start
        self.assertEqual(result.returncode, expected, (result.stdout[:300], result.stderr[:180]))
        self.assertEqual(result.stderr, b"")
        reply = json.loads(result.stdout, object_pairs_hook=unique)
        if os.environ.get("FSS_RC_T90_TRACE") == "1":
            print(json.dumps(dict(case=self.id(), binary=self.pin, command=args[0], elapsed_ns=elapsed,
                                  code=result.returncode, error=reply.get("error_id"), work=reply.get("work_used"),
                                  input_bytes=reply.get("input_bytes"), source=reply.get("source_sha256"),
                                  output_bytes=reply.get("output_bytes"), twin=reply.get("twin_sha256"),
                                  stdout_bytes=len(result.stdout), stdout_digest=digest(result.stdout)),
                             sort_keys=True), flush=True)
        return reply

    def compile(self, raw=OBJ, name="input.obj", up="z", role=True, extra=(), expected=0, occupied=False):
        with tempfile.TemporaryDirectory(prefix="t90-") as temp:
            folder = Path(temp)
            files = {name: raw}
            if occupied:
                files[OUTPUT] = b"prior publication"
            for path, value in files.items():
                (folder / path).write_bytes(value)
            args = ["twin", "compile", "--input", name, "--out", OUTPUT,
                    "--units", "meters" if role else "relative", "--handedness", "right", "--up", up,
                    *(ROLE if role else []), *extra]
            reply = self.invoke(folder, args, expected)
            if expected:
                self.assertEqual(reply["schema"], "fss.cli_error.v1")
                self.assertEqual(reply["error_id"], "ERR-CLI-RUNTIME-FAILURE-001" if expected == 1
                                 else "ERR-CLI-MALFORMED-VALUE-001")
                self.assertTrue(reply["message"])
            else:
                package = oracle(raw, up, role)
                files[OUTPUT] = package
                self.check_report(reply)
                self.assertEqual(reply["source_sha256"], digest(raw))
                self.assertEqual(reply["twin_sha256"], digest(package))
                self.assertEqual((reply["vertices"], reply["triangles"]), (4, 2))
                self.assertEqual((reply["input_bytes"], reply["output_bytes"]), (len(raw), len(package)))
                self.assertEqual((reply["format"], reply["source_up"]), (Path(name).suffix[1:].lower(), up))
                self.assertEqual(reply["scale"], "estimated" if role else "relative")
                self.assertEqual((reply["support"], reply["opaque"]), (role, role))
                self.assertLessEqual(reply["work_used"], reply["work_limit"])
            actual = {p.name: p.read_bytes() for p in folder.iterdir()}
            self.assertEqual(actual, files)
            return reply, actual.get(OUTPUT)

    def test_exact_object_and_work_boundary(self):
        a = self.compile(extra=["--source-sha256", digest(OBJ)])
        self.assertEqual(a, self.compile())
        self.assertEqual(digest(a[1]), "sha256:00b84f97466c39566d1558fe17ddb11aee9a55dd367494db616e426cd8fbff26")
        limit = a[0]["work_used"]
        self.assertEqual(self.compile(extra=["--work-units", str(limit)])[1], a[1])
        self.compile(extra=["--work-units", str(limit - 1)], expected=1)
        self.compile(expected=1, occupied=True)
        self.compile(extra=["--source-sha256", digest(OBJ_Y)], expected=1)

    def test_equivalent_y_up_inputs_preserve_distinct_sources(self):
        a = self.compile(OBJ_Y, "A.OBJ", "y")
        b = self.compile(glb(), "B.glb", "y")
        self.assertEqual(a, self.compile(OBJ_Y, "A.OBJ", "y"))
        self.assertEqual(b, self.compile(glb(), "B.glb", "y"))
        self.assertEqual(a[1][:16], b[1][:16])
        self.assertNotEqual(a[1][16:48], b[1][16:48])
        self.assertEqual(a[1][48:-32], b[1][48:-32])
        self.assertNotEqual(a[1][-32:], b[1][-32:])

    def test_refusal_never_publishes(self):
        for raw in (b"", OBJ.replace(b"-0", b"NaN"), OBJ.replace(b"-2", b"-3"), b"v 1 2 3\n" * 65537,
                    OBJ.replace(b"-1", b"99"), OBJ + b"curv 0 1 1 2\n"):
            with self.subTest(source=digest(raw)):
                self.compile(raw, expected=1)
        for raw in (glb()[:-1], glb().replace(b'"byteStride":16', b'"byteStride":10')):
            self.compile(raw, "B.glb", "y", expected=1)
        self.compile(glb(), "B.glb", "z", expected=2)
        for extra in (["--support", "true"], ["--opaque", "yes"], ["--up", "z"], ["--work-units", "0"],
                      ["--source-sha256", "sha256:" + "0" * 64], ["--activate"]):
            self.compile(role=False, extra=extra, expected=2)

    def forecast(self, package, last_x):
        _, rig, query = strip_inputs(1, last_x=last_x)
        rig = encode(dict(json.loads(rig), source_scene_digest=digest(OBJ), twin_digest=digest(package),
                          evaluation_scope=scope("z")))
        query = encode(dict(json.loads(query), rig_sha256=digest(rig)))
        with tempfile.TemporaryDirectory(prefix="t90-consume-") as temp:
            folder = Path(temp)
            files = {"mesh": package, "rig": rig, "query": query}
            for name, value in files.items():
                (folder / name).write_bytes(value)
            reply = self.invoke(folder, ["fuse", "scene", "world-forecast", "--twin", "mesh",
                                         "--rig", "rig", "--observations", "query"])
            self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, files)
            report = reply["report"]
            self.assertEqual(report["basis"]["twin_digest"], digest(package))
            self.assertEqual(report["basis"]["rig_digest"], digest(rig))
            self.assertEqual(report["basis"]["query_digest"], digest(query))
            return report

    def test_real_consumer_and_no_implicit_support(self):
        report = self.forecast(self.compile()[1], 2.25)
        self.assertEqual([r["supports"] for r in report["track_receipts"]], [1, 1])
        handoff = report["handoff_forecast"]
        self.assertEqual(handoff["total_mass"], 850)
        self.assertEqual(handoff["no_modeled_observation_mass"], 850)
        self.assertEqual(handoff["next_cameras"], [])
        missing = self.forecast(self.compile(role=False)[1], 2.25)
        self.assertEqual([r["disposition"] for r in missing["track_receipts"]], ["support_unavailable"] * 2)
        self.assertIsNone(missing["handoff_forecast"])


class MeshCompile(InstalledMesh):
    """Repeat the same installed cases with an independent Draft 2020-12 reader."""

    @classmethod
    def setUpClass(cls):
        from jsonschema import Draft202012Validator
        super().setUpClass()
        Draft202012Validator.check_schema(cls.schema)
        cls.external = Draft202012Validator(cls.schema)

    def check_report(self, reply):
        self.external.validate(reply)
