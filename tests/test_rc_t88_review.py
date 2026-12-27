"""RC-T88 installed-command replay of the bundled, rendered after-hours clip.

Run with FSS_BIN pointing at the installed fss with its fss-infer companion.
Only this local fixture is admitted. No live sensors, network or effect endpoints.
"""

import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[1]
MOVIE = REPO / "website/public/watch/night-digest/after-hours.mp4"
YOLO = REPO / "models/yolox-nano/yolox_nano.fmpk"
SQUEEZE = REPO / "models/squeezenet11-verifier/squeezenet11_verifier_v1.fmpk"
MOVIE_ID = "sha256:46d6ff6b1c9459e062722f975d80d69515cd35ee8f0dffe4a32ea5129372587d"
IMPORT = "sha256:8e1409968181e63154db2085f5d74aa6f7bc74e81b076c120fa91515faed16af"
DETECTOR = "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74"
VERIFIER = "sha256:3ed8f0e807686df4f88895be2c910c0abf4f5ad0438648ac35adb4efc439fe16"
SITE = "site:juniper-house"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate key in trace")
    return record


def snapshot(root):
    return {p.relative_to(root): (digest(p.read_bytes()) if p.is_file() else "dir")
            for p in root.rglob("*")}


def review_flags(limit=2, verifier=SQUEEZE, pin=VERIFIER):
    return ["--review-package", str(verifier), "--review-package-digest", pin,
            "--max-review-crops", str(limit)]


class RecordedProposalReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        location = Path(os.environ["FSS_BIN"]).absolute()
        if location.name != "fss" or not location.is_file():
            raise ValueError("FSS_BIN must name the installed fss")
        cls.directory = location.parent
        companion = cls.directory / "fss-infer"
        cls.binary = digest(location.read_bytes())
        if not hmac.compare_digest(digest(companion.read_bytes()), cls.binary):
            raise ValueError("fss and fss-infer must belong to the same installed build")
        for path, expected in [(YOLO, DETECTOR), (SQUEEZE, VERIFIER), (MOVIE, MOVIE_ID)]:
            if not hmac.compare_digest(digest(path.read_bytes()), expected):
                raise ValueError(f"wrong fixture generation for {path.name}")
        schema = json.loads((REPO / "schemas/package_proposal_review.v1.json").read_bytes(),
                            object_pairs_hook=unique)
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="t88-recorded-")
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)
        self.root = self.work / "site"
        self.site = ["--root", str(self.root), "--site", SITE]
        reply, _ = self.invoke(
            "media", "import", *self.site, "--input", str(MOVIE), "--sensor", "sensor:porch",
            "--stream", "stream:after-hours", "--media-format", "mp4avc", "--receive-time-ns",
            "110000000000", "--capture-start-ns", "100000000000", "--capture-uncertainty-ns",
            "1000000", "--assumed-fps", "8", "--json", unified=True,
        )
        self.assertEqual((reply["input_sha256"], reply["import_identity"]), (MOVIE_ID, IMPORT))
        self.before = snapshot(self.root)

    def tearDown(self):
        self.assertEqual(snapshot(self.root), self.before, "preview changed the deployment")

    def invoke(self, *args, unified=False, refuse=False):
        # Only the two installed identities are eligible. No inherited binary search.
        env = {"PATH": str(self.directory), "HOME": str(self.work), "LC_ALL": "C"}
        begin = time.monotonic_ns()
        response = subprocess.run(
            ["fss" if unified else "fss-infer", *args], cwd=self.work,
            env=env, capture_output=True, timeout=225, check=False,
        )
        duration = time.monotonic_ns() - begin
        if refuse:
            self.assertNotEqual(response.returncode, 0)
            self.assertNotIn(b"review_report_digest=", response.stderr)
            self.assertNotIn(b"fss.package_proposal_review", response.stdout)
            self.assertFalse(response.stdout, response.stdout[:180])
            return response.stderr
        self.assertEqual(response.returncode, 0, response.stderr[:400])
        payload = json.loads(response.stdout, object_pairs_hook=unique)
        return payload, (response.stdout, response.stderr, duration)

    def detect(self, *flags, frames=2, threads=2, unified=False, refuse=False, detector=YOLO, pin=DETECTOR):
        prefix = ["infer"] if unified else []
        return self.invoke(
            *prefix, "package-detect", *self.site, "--import-id", IMPORT, "--first-segment", "0",
            "--frames", str(frames), "--package", str(detector), "--package-digest", pin,
            "--interpretation", "ycbcr", "--threads", str(threads), *flags,
            unified=unified, refuse=refuse,
        )

    def check_review(self, item, observation, baseline):
        wire, stderr, wall = observation
        self.validator.validate(item)
        self.assertTrue(wire.endswith(b'"detector":' + baseline + b"}\n"))
        self.assertEqual(item["detector_digest"], digest(baseline))
        self.assertEqual(item["detector"], json.loads(baseline, object_pairs_hook=unique))
        self.assertEqual(item["detector"]["source_import"], IMPORT)
        candidates = [(frame, box) for frame in item["detector"]["frames"]
                      for box in frame["detections"]]
        count = min(len(candidates), item["max_crops"])
        self.assertEqual((item["proposals"], item["reviewed"], len(item["reviews"]), item["unreviewed"]),
                         (len(candidates), count, count, len(candidates) - count))
        kernel = item["verifier"]
        totals = sum(row["steps"] for row in kernel["operators"])
        slow = sum(row["steps"] for row in kernel["operators"] if row["fallback"] != "none")
        self.assertEqual((totals, slow), (kernel["nodes"], kernel["fallback_nodes"]))
        for reviewed, (frame, box) in zip(item["reviews"], candidates[:count], strict=True):
            for key in ("segment", "inference_identity"):
                self.assertEqual(reviewed[key], frame[key])
            for key in ("row", "class_index", "bounds_subpixel"):
                self.assertEqual(reviewed[key], box[key])
            self.assertEqual(reviewed["executed_macs"], kernel["planned_macs"])
            self.assertNotEqual(int(reviewed["logit_f32_bits"], 16) & 0x7f800000, 0x7f800000)
        observed = unique([line.split("=", 1) for line in stderr.decode().splitlines() if "=" in line])
        self.assertEqual(observed["review_report_digest"], digest(wire))
        self.assertEqual(observed["deployment_mutated"], "false")
        times = json.loads(observed["review_crops_ns"])
        self.assertEqual(len(times), count)
        self.assertTrue(all(t > 0 for t in times))
        elapsed = int(observed["review_analysis_ns"])
        self.assertLessEqual(sum(times), elapsed)
        self.assertLessEqual(elapsed, int(observed["review_delivery_ns"]))
        self.assertLessEqual(int(observed["review_delivery_ns"]), wall)
        if count:
            start = int(observed["review_first_proposal_ns"])
            first = int(observed["review_first_crop_ns"])
            self.assertEqual(first - start, times[0])
            self.assertLessEqual(first, elapsed)
            self.assertGreater(start, 0)
            self.assertEqual(int(observed["review_optimized_runs"]), count)
            for field in ("review_max_peak_live_bytes", "review_resident_bytes",
                          "review_threads_requested", "review_max_threads_used"):
                self.assertGreater(int(observed[field]), 0)
        else:
            self.assertEqual(observed["review_first_proposal"], "censored_no_proposals")
            self.assertNotIn("review_first_crop_ns", observed)
        # This optional trace contains only the public fixture's derived IDs and costs.
        if os.environ.get("FSS_RC_T88_TRACE") == "1":
            print(json.dumps({
                "build": self.binary, "movie": MOVIE_ID, "wall_ns": wall, "trace": observed,
                "detector": item["detector_digest"], "source": item["import_root"],
                "dispatch": kernel["dispatch_digest"], "observations": item["reviews"],
                "proposals": len(candidates), "unreviewed": item["unreviewed"],
                "scope": item["review_scope"], "decision": item["decision"],
            }, separators=(",", ":"), sort_keys=True), flush=True)

    def test_01_installed_pair_repeats_the_exact_detector_and_never_confirms_one_view(self):
        _, (baseline, _, _) = self.detect()
        export = self.work / "review.json"
        flags = review_flags()
        result, receipt = self.detect(*flags, "--report-out", str(export))
        self.check_review(result, receipt, baseline)
        self.assertEqual(export.read_bytes(), receipt[0])
        self.assertEqual(export.stat().st_mode & 0o077, 0)
        self.assertEqual([r["row"] for r in result["reviews"]], [1283, 1334])
        self.assertEqual(result["review_scope"], "all_proposals_reviewed")
        self.assertEqual(result["reviews"][0]["bounds_subpixel"], [109001, 38585, 114339, 52515])
        self.assertEqual(len({r["crop_digest"] for r in result["reviews"]}), 2)
        # Switch both frontend and thread count. Formatting, coverage and IDs must survive.
        _, (second, _, _) = self.detect(*flags, unified=True, threads=1)
        self.assertEqual(receipt[0], second)
        for change in [
            {"corroborated": True}, {"effects_authorized": True}, {"decision": "confirm"},
            {"shared_domains": []}, {"absence_certifiable": True}, {"review_scope": "no_proposals"},
        ]:
            self.assertFalse(self.validator.is_valid(result | change), change)
        tampered = copy.deepcopy(result)
        del tampered["detector"]["privacy_mask"]
        self.assertFalse(self.validator.is_valid(tampered))
        tampered = copy.deepcopy(result)
        tampered["verifier"]["archive_digest"] = DETECTOR
        self.assertFalse(self.validator.is_valid(tampered))
        # Still structurally valid, but a different frame's row is not this observation.
        tampered = copy.deepcopy(result)
        tampered["reviews"].reverse()
        self.validator.validate(tampered)
        with self.assertRaises(AssertionError):
            self.check_review(tampered, receipt, baseline)

    def test_02_budget_does_not_erase_candidates_or_claim_coverage(self):
        threshold = ["--minimum-score-ppm", "1000"]
        _, (baseline, _, _) = self.detect(*threshold, frames=1)
        result, receipt = self.detect(*review_flags(1), *threshold, frames=1)
        self.check_review(result, receipt, baseline)
        self.assertEqual(result["review_scope"], "crop_budget_exhausted")
        self.assertEqual((result["proposals"], result["unreviewed"]), (173, 172))

    def test_03_masked_pixels_are_not_reviewed(self):
        mask = ["privacy", "set-mask", *self.site, "--sensor", "sensor:porch",
                "--resolution", "640x360", "--rect", "0,0,640,360", "--json"]
        proposal, _ = self.invoke(*mask, unified=True)
        self.assertEqual(proposal["status"], "proposed")
        self.assertEqual(proposal["masked_rectangles"], [[0, 0, 640, 360]])
        # Only this disposable synthetic site is under test.
        self.invoke(*mask, "--approve", proposal["approval_digest"], unified=True)
        self.before = snapshot(self.root)
        _, (baseline, _, _) = self.detect(frames=1)
        result, receipt = self.detect(*review_flags(1), frames=1)
        self.check_review(result, receipt, baseline)
        self.assertEqual(result["review_scope"], "no_proposals")
        self.assertEqual(result["detector"]["privacy_mask"]["binding"], "sensor_policy")
        self.assertEqual(result["reviews"], [])

    def test_04_invalid_arguments_and_missing_or_disallowed_packages_fail_closed(self):
        target = self.work / "withheld.json"
        flags = review_flags(1)
        damaged = self.work / "changed.fmpk"
        data = bytearray(SQUEEZE.read_bytes())
        data[-1] ^= 1
        damaged.write_bytes(data)
        alias = self.work / "alias.fmpk"
        alias.symlink_to(SQUEEZE)
        invalid = {
            "unpaired": b"required option --max-review-crops",
            "no_limit": b"required option --max-review-crops",
            "no_pin": b"required option --review-package-digest",
            "zero": b"--max-review-crops must be 1..64",
            "excess": b"--max-review-crops must be 1..64",
            "retention": b"ordinary unretained preview",
            "bursts": b"ordinary unretained preview",
            "different_generation": b"admitted YOLOX-Nano and SqueezeNet",
            "rehashed": b"admitted YOLOX-Nano and SqueezeNet",
        }
        for name, argv in [
            ("unpaired", flags[:2]), ("no_pin", flags[:2] + flags[4:]),
            ("no_limit", flags[:-2]), ("zero", review_flags(0)), ("excess", review_flags(65)),
            ("retention", flags + ["--retain", "yes"]),
            ("bursts", flags + ["--sentinel-every-frames", "1", "--sentinel-burst-frames", "1",
                                "--sentinel-max-inferences", "1"]),
            ("absent", review_flags(1, self.work / "missing.fmpk")),
            ("symlink", review_flags(1, alias)), ("different_generation", review_flags(1, YOLO, DETECTOR)),
            ("changed", review_flags(1, damaged)), ("rehashed", review_flags(1, damaged, digest(data))),
            ("read_cap", flags + ["--max-read-objects", "1"]),
            ("mac_cap", flags + ["--max-macs", "1"]),
            ("byte_cap", flags + ["--max-tensor-bytes", "1"]),
            ("output_cap", flags + ["--max-output-bytes", "1"]),
        ]:
            with self.subTest(name=name):
                error = self.detect(*argv, "--report-out", str(target), frames=1, refuse=True)
                if name in invalid:
                    self.assertIn(b"ERR-CLI-MALFORMED-VALUE-001", error)
                    self.assertIn(invalid[name], error)
                elif name in {"mac_cap", "byte_cap", "output_cap"}:
                    self.assertEqual(
                        error,
                        b"ERR-PACKAGE-DETECT-REQUEST-001: package detection request outside its contract\n",
                    )
                else:
                    self.assertIn(b"ERR-CLI-RUNTIME-FAILURE-001", error)
                    self.assertNotIn(b"unknown option", error)
                self.assertFalse(target.exists())
                self.assertEqual(snapshot(self.root), self.before)
        self.detect(*flags, frames=1, detector=SQUEEZE, pin=VERIFIER, refuse=True)
        self.detect(*flags, frames=1, detector=damaged, refuse=True)


if __name__ == "__main__":
    unittest.main()
