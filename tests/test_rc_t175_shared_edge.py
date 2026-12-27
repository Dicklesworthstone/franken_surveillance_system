"""RC-T175. Installed forecast at a shared edge with independent interchange bytes.

Run python3 -B -m unittest tests.test_rc_t175_shared_edge with FSS_BIN pointing
at the installed unified tool. FSS_RC_T174_TRACE=1 enables the shared JSONL trace.
"""
import json

from tests import test_rc_t174_world_forecast as wire
from tests.test_rc_t90_mesh_compile import OBJ, oracle, scope


def contact(x, y=1.5, *, role=True):
    package = oracle(OBJ, "z", role=role)
    _, rig, query = wire.strip_inputs(1, last_x=x)
    rig = wire.encode(dict(json.loads(rig), source_scene_digest=wire.digest(OBJ),
                           twin_digest=wire.digest(package), evaluation_scope=scope("z")))
    query = dict(json.loads(query), rig_sha256=wire.digest(rig))
    last = query["observations"][-1]
    del last["evidence_digest"]
    last["pixel_max"][1] = last["pixel_min"][1] = 240 + 100 * (1.5 - y)
    last["evidence_digest"] = wire.digest(wire.encode(last))
    return package, rig, wire.encode(query)


class SharedEdge(wire.InstalledForecast):
    # Use the installed direct/unified parity harness with separately encoded
    # geometry. No call to either the OBJ or the GLB compiler is needed.
    def check_supports(self, files, count):
        report = self.forecast(files)
        self.assertEqual([r["supports"] for r in report["track_receipts"]], [1, count])
        self.assertEqual(len(report["motion_modes"]), count)
        front = report["route_frontier"]
        self.assertEqual(front["unresolved_sources"], 0)
        self.assertEqual(len(front["routes"]), count)
        for row in front["routes"]:
            self.assertEqual(row["destination_feature"], "walk")
            self.assertTrue(row["found"])
            self.assertEqual(row["compatible_motion_modes"], 1)
        handoff = self.check_mass(report, count, count)
        self.assertEqual(handoff["total_mass"], 850 * count)
        self.assertEqual(handoff["no_modeled_observation_mass"], 850 * count)
        self.assertTrue(all(branch["protected"] for branch in handoff["routes"]))

    def test_both_faces_on_shared_diagonal_and_vertex(self):
        for x, y in [(2.5, 1.5), (0.0, 0.0)]:
            with self.subTest(x=x, y=y):
                self.check_supports(contact(x, y), 2)

    def test_each_side_has_one_support(self):
        for x in [2.49999, 2.50001]:
            self.check_supports(contact(x), 1)

    def test_near_miss_remains_unroutable(self):
        # Inside the optical inclusion margin, materially above roundoff.
        self.forecast(contact(2.5 + 1e-11), expected="ROUTE")
        self.forecast(contact(2.5), work=1, expected="TWIN")
        unsupported = self.forecast(contact(2.5, role=False))
        self.assertIsNone(unsupported["handoff_forecast"])
        self.assertEqual([r["disposition"] for r in unsupported["track_receipts"]],
                         ["support_unavailable"] * 2)
