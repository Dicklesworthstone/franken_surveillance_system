"""RC-T202. Reprice installed read-only hydration from file and transport bytes.

Use an installed FSS_BIN. Set FSS_TRACE_HYDRATION=1 on Linux for the
independent retained-read check. Only fixture identities and costs are logged.
"""
import base64
import hashlib
import json
import os
import re
import tempfile
import time
import unittest
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

from scripts.verify_agent_reply import Rejected, basis_digest, native_bytes, strict_json
from tests.installed_contract import InstalledContract

ROOT = Path(__file__).resolve().parents[1]
PRINCIPAL = "principal:hydration-e2e-owner"
# Pinned all-mask outputs. Independently decoded on 2026-12-28 with
# Pillow 12.1.1 in the lab. Each RGB channel has extrema (16, 16).
FILL = {
    (176, 144): "sha256:3435fb1684e00dd316f8bbf34a00b30409aaf107726b2936fb1326481740041e",
    (64, 48): "sha256:6597154c02ca43bf6face916c80937f13b07999ee44976ef00d46b2cbb017e43",
}
MEDIA = {
    "annexb": ("crates/fss-codec-h264/tests/fixtures/decode/p_qcif_ref3_p4x4.h264",
               "66e44951f087dea9c1693a4dcd8f78e844c22feb880373031261f5e61ef1fd02"),
    "hevc": ("crates/fss-codec-h265/tests/fixtures/decode/f_qcif_default.h265",
             "d7655accfd8c6445145ff6c13c9af8e7a434cd12ad2551e1ddf4dbbb1bb26472"),
    "mjpeg": ("tests/fixtures/media/mjpeg/mjpeg_clean_3frames.mjpeg",
              "5d0ad1de84dd83b354310d873ec1f1f8d02557b33b4420f3838673679d7591e7"),
}


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def snapshot(root):
    rows = [(p.relative_to(root).as_posix(), p.stat().st_mtime_ns,
             sha(p.read_bytes()) if p.is_file() else None) for p in sorted(root.rglob("*"))]
    return sha(json.dumps(rows, separators=(",", ":")).encode())


def decoder_work(stream, codec, indices):
    # Both pinned video fixtures have a single slice per picture, no AUD,
    # parameter sets in the first access unit and one initial keyframe.
    # Each requested range starts there, including a repeated first picture.
    starts = list(re.finditer(rb"\x00\x00\x00?\x01", stream))
    slices = [m.start() for m in starts
              if ((stream[m.end()] & 31) in (1, 5) if codec == "annexb"
                  else (stream[m.end()] >> 1 & 63) < 32)]
    return sum(slices[index + 1] + (index + 1) * 9 * 1024 * 1024 for index in indices)


def encoder_work(jpeg):
    # Read SOF0 dimensions and component count from the actual encoded frame.
    start = jpeg.index(b"\xff\xc0") + 4
    height = int.from_bytes(jpeg[start + 1:start + 3], "big")
    width = int.from_bytes(jpeg[start + 3:start + 5], "big")
    channels = jpeg[start + 5]
    if (not jpeg.startswith(b"\xff\xd8") or not jpeg.endswith(b"\xff\xd9")
            or channels != 3 or not width or not height):
        raise ValueError("expected a complete RGB-derived baseline JPEG")
    blocks = ((width + 7) // 8) * ((height + 7) // 8)
    # Configuration + input/output hashes + encoder id, sample preparation,
    # block transform, emitted entropy/headers and final output hash.
    units = 640 + channels * width * height + blocks * (1 + channels * (64 + 4096)) + 2 * len(jpeg)
    return width, height, units


def read_totals(path, site):
    # Reassemble a complete access from its descriptor reads. Count empty
    # attempts too. Only immutable spool files have the 52-byte FSSSPOOL header.
    physical = attempts = headers = 0
    root = str(site.resolve()) + "/"
    for line in path.read_text().splitlines():
        if re.search(r"\b(connect|sendto)\(", line):
            raise ValueError("unexpected network operation")
        if root not in line:
            continue
        if "openat(" in line and "O_RDONLY" in line:
            attempts += 1
            if filename := re.search(r" = \d+<([^>]+)>$", line):
                file = Path(filename[1])
                if file.parent == site / "objects/spool/objects":
                    raw = file.read_bytes()
                    if raw[:8] != b"FSSSPOOL" or len(raw) < 52:
                        raise ValueError("unexpected retained object")
                    headers += 52
        elif m := re.search(r"\b(?:read|readv|pread64)\(.* = (\d+)$", line):
            physical += int(m[1])
        else:
            raise ValueError("unexpected retained access")
    return dict(siteBytes=physical, storageOperations=attempts, headerBytes=headers,
                retainedReadBytes=physical - headers)


class HydrationCosts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pkg = InstalledContract("fss-file", "fss-mcp", "fss-event")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="rc-t202-")
        self.addCleanup(tmp.cleanup)
        self.cwd = Path(tmp.name).resolve()
        self.trace = os.environ.get("FSS_TRACE_HYDRATION") == "1"
        self.serial = 0

    def imported(self, codec):
        self.policy = None
        self.codec = codec
        name, pin = MEDIA[codec]
        self.stream = (ROOT / name).read_bytes()
        self.assertEqual(sha(self.stream), "sha256:" + pin)
        self.site = self.cwd / codec
        result = self.pkg.run(
            "fss-file", "import", "--root", self.site, "--site", "site:bounds",
            "--input", ROOT / name, "--sensor", "sensor:site", "--stream", "stream:one",
            "--receive-time-ns", "1000000000", "--media-format", codec, "--json",
            cwd=self.cwd, timeout=45,
        )
        self.assertEqual((result.returncode, len(result.stderr)), (0, 0))
        receipt = strict_json(result.stdout)
        self.assertEqual(receipt["verified_source_sha256"], sha(self.stream))
        self.assertGreaterEqual(receipt["segment_count"], 2)
        self.import_id = receipt["import_identity"]
        self.before = snapshot(self.site)
        print(json.dumps(dict(case=self._testMethodName, codec=codec, site=self.before,
                              source=sha(self.stream), imported=self.import_id,
                              programs=self.pkg.programs, bundle=self.pkg.pin)), flush=True)

    def issue(self, mcp, level, args, grant, consent, trace):
        options = ["--root", self.site, "--principal", PRINCIPAL]
        if grant:
            options += ["--grant-capability" if mcp else "--capability", "CAP-AGENT-HYDRATE-" + grant + "-001"]
        if consent:
            options += ["--allow-visual-hydration"]
        selector = dict(target="evidence-hydration", level=level, import_id=self.import_id, **args)
        if not mcp:
            for key, value in selector.items():
                value = ",".join(map(str, value)) if isinstance(value, list) else str(value)
                options.extend(["--" + key.replace("_", "-"), value])
            return self.pkg.run("fss", "query", "--json", *options, cwd=self.cwd,
                                timeout=45, read_trace=trace)
        records = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-06-18", capabilities={},
                                                      clientInfo=dict(name="fixture", version="1"))),
            dict(method="notifications/initialized"),
            dict(id=2, method="tools/call", params=dict(name="query", arguments=selector)),
        ]
        stream = "".join(json.dumps(dict(jsonrpc="2.0", **r)) + "\n" for r in records)
        return self.pkg.run("fss-mcp", *options, cwd=self.cwd, timeout=45, input_bytes=stream.encode())

    def query(self, level, *, mcp=False, grant="level", consent=True, denied=False, **args):
        self.serial += 1
        trace = self.cwd / f"{self.serial}.trace" if self.trace and not mcp else None
        started = time.monotonic_ns()
        proc = self.issue(mcp, level, args, level if grant == "level" else grant,
                          level == "H3" and consent, trace)
        elapsed = time.monotonic_ns() - started
        self.assertEqual(snapshot(self.site), self.before)
        self.assertEqual(len(proc.stderr), 0)
        if mcp:
            self.assertEqual(proc.returncode, 0)
            answers = [strict_json(line) for line in proc.stdout.splitlines()]
            self.assertEqual([r["id"] for r in answers], [1, 2])
            result = answers[1]["result"]
            self.assertIs(result["isError"], denied)
            contents = result["content"]
            self.assertEqual(contents[0]["type"], "text")
            raw = native_bytes(contents[0]["text"].encode())
        else:
            self.assertEqual(proc.returncode == 0, not denied)
            raw = native_bytes(proc.stdout)
        reply = strict_json(raw)
        self.assertEqual(reply["principalId"], PRINCIPAL)
        self.assertEqual(reply["payloadSchema"], "fss.agent_hydration_" + level.lower() + ".v1")
        self.assertEqual(self.pkg.reader.verify(reply), not denied)
        if mcp:
            if level == "H3" and not denied:
                self.assertTrue(result["structuredContent"] == reply)
                expected = [dict(type="image", mimeType="image/jpeg", data=f["jpegBase64"])
                            for f in reply["payload"]["frames"]]
                self.assertTrue(contents[1:] == expected)
            else:
                self.assertEqual(len(contents), 1)
                self.assertNotIn("structuredContent", result)
        # Price only the exact original JSON member. Confirm the slice before counting it.
        body = raw.split(b'"payload":', 1)[1].rsplit(b',"payloadDigest":', 1)[0]
        self.assertTrue(strict_json(body) == reply["payload"])
        self.assertEqual(sha(body), reply["payloadDigest"])
        budgets = reply["budgets"]
        spent = budgets["consumed"]
        for key, value in budgets["requested"].items():
            self.assertEqual(value - spent[key], budgets["remaining"][key], key)
        traced = read_totals(trace, self.site) if trace else None
        if traced is not None:
            self.assertEqual(traced["retainedReadBytes"] + (0 if denied else len(body)), spent["bytes"])
            self.assertEqual(traced["storageOperations"], spent["storageOperations"])
        if denied:
            self.assertEqual(body, b"null")
            self.assertEqual((spent["tokens"], spent["privacyExposure"]), (0, 0))
            self.assertFalse(b"jpegBase64" in proc.stdout or b"image/jpeg" in proc.stdout)
        else:
            self.assertEqual(spent["privacyExposure"], Decimal("0.5" if level == "H3" else "0.25"))
            self.check_quote(reply, len(body), args.get("segment_indices", [0]))
        print(json.dumps(dict(case=self._testMethodName, codec=self.codec, call=self.serial,
                              mcp=mcp, level=level, grants=grant, consent=consent, options=args,
                              outcome=reply["outcome"], error=reply["errorId"], exit=proc.returncode,
                              elapsed_ns=elapsed, wireBytes=len(proc.stdout), envelopeBytes=len(raw),
                              payloadBytes=0 if denied else len(body), tokens=spent["tokens"],
                              bytes=spent["bytes"], attempts=spent["storageOperations"], measured=traced,
                              exposure=str(spent["privacyExposure"]), envelope=sha(raw), wire=sha(proc.stdout),
                              receipt=reply["decisionFingerprint"], payload=sha(body),
                              basis=basis_digest(reply["contractBasis"]))), flush=True)
        return reply

    def check_quote(self, reply, size, indices):
        payload = reply["payload"]
        cost = payload["budget"]
        self.assertEqual(cost["pricingProfile"], "payload_and_retained_bytes_v3")
        self.assertIs(payload["effectAuthority"], False)
        self.assertEqual(payload["target"], "import:" + self.import_id)
        spent = reply["budgets"]["consumed"]
        self.assertEqual(cost["budgetVector"], spent)
        self.assertEqual((cost["serializedBytes"], cost["payloadTokens"]), (size, (size + 3) // 4))
        self.assertEqual((spent["bytes"], spent["tokens"], spent["storageOperations"]),
                         (size + cost["retainedReadBytes"], (size + 3) // 4, cost["storageOperations"]))
        self.assertGreater(cost["retainedReadBytes"], 0)
        self.assertGreater(cost["storageOperations"], 0)
        self.assertLessEqual(cost["mediaBytesRead"], cost["retainedReadBytes"])
        if payload["level"] == "H2":
            self.assertIs(payload["rawMediaDisclosed"], False)
            self.assertEqual(payload["receipt"]["receiptDigest"], reply["decisionFingerprint"])
            self.assertEqual((cost["mediaBytesRead"], cost["decodeWorkUnits"], cost["encodeWorkUnits"]),
                             (0, 0, 0))
            return
        self.assertEqual(payload["receiptDigest"], reply["decisionFingerprint"])
        self.assertEqual([f["segmentIndex"] for f in payload["frames"]], indices)
        self.assertEqual(any("full visible scene" in warning for warning in reply["warnings"]),
                         self.policy is None)
        jpeg_bytes = work = 0
        for frame in payload["frames"]:
            receipt = frame["receipt"]
            jpeg = base64.b64decode(frame["jpegBase64"], validate=True)
            self.assertEqual(sha(jpeg), receipt["outputJpegSha256"])
            self.assertEqual(len(jpeg), receipt["outputBytes"])
            self.assertEqual(receipt["sourceImportId"], self.import_id)
            if self.policy is None:
                self.assertEqual(receipt["privacyMaskBinding"], "no_policy_declared")
                self.assertEqual(receipt["appliedRedactionTransform"], "none:no_policy_at_anchor")
                self.assertIsNone(receipt["privacyMaskGeneration"])
                self.assertIsNone(receipt["privacyMaskPolicyDigest"])
            else:
                self.assertEqual(receipt["privacyMaskBinding"], "sensor_policy")
                self.assertEqual(receipt["appliedRedactionTransform"], "transform:bounding_box_redact")
                self.assertEqual(receipt["privacyMaskGeneration"], self.policy["generation"])
                self.assertEqual(receipt["privacyMaskPolicyDigest"], self.policy["policy_digest"])
                self.assertEqual(sha(jpeg), FILL[tuple(receipt["sourceDimensions"])])
            self.assertEqual(receipt["unmaskedAccess"], "refused")
            width, height, units = encoder_work(jpeg)
            self.assertEqual((width, height), (receipt["width"], receipt["height"]))
            work += units
            jpeg_bytes += len(jpeg)
        self.assertEqual(payload["totalOutputBytes"], jpeg_bytes)
        self.assertEqual(cost["encodeWorkUnits"], work)
        self.assertGreater(cost["decodeWorkUnits"], 0)
        if self.codec != "mjpeg":
            self.assertEqual(cost["decodeWorkUnits"], decoder_work(self.stream, self.codec, indices))
        # Each prediction range reopens the video source. MJPEG shares the
        # retained source chunk for all selected frames.
        loads = 1 if self.codec == "mjpeg" else len(indices)
        self.assertEqual(cost["mediaBytesRead"], len(self.stream) * loads)

    def thresholds(self, level, **args):
        baseline = self.query(level, **args)
        cost = baseline["payload"]["budget"]
        for mcp in (False, True):
            exact = self.query(level, mcp=mcp, budget_tokens=cost["payloadTokens"], **args)
            self.assertEqual(exact["payloadDigest"], baseline["payloadDigest"])
            self.assertEqual(exact["decisionFingerprint"], baseline["decisionFingerprint"])
            short = self.query(level, mcp=mcp, denied=True, budget_tokens=cost["payloadTokens"] - 1, **args)
            self.assertEqual(short["errorId"], "ERR-HYDRATION-BOUNDS-001")
            self.assertEqual(short["budgets"]["consumed"]["bytes"], cost["retainedReadBytes"])
            self.assertEqual(short["budgets"]["consumed"]["storageOperations"], cost["storageOperations"])
        return baseline

    def test_exact_and_one_short(self):
        for codec in MEDIA:
            with self.subTest(codec=codec):
                self.imported(codec)
                self.thresholds("H2")
                args = dict(segment_indices=[0, 1])
                base = self.thresholds("H3", **args)
                output = base["payload"]["totalOutputBytes"]
                for mcp in (False, True):
                    exact = self.query("H3", mcp=mcp, max_h3_bytes=output, **args)
                    # The reported limit changes. No image or evidence can change.
                    self.assertEqual(exact["decisionFingerprint"], base["decisionFingerprint"])
                    self.assertTrue(exact["payload"]["frames"] == base["payload"]["frames"])
                    short = self.query("H3", mcp=mcp, denied=True, max_h3_bytes=output - 1, **args)
                    self.assertEqual(short["errorId"], "ERR-HYDRATION-BOUNDS-001")
                    self.assertGreater(short["budgets"]["consumed"]["bytes"], 0)

    def test_price_and_image_follow_current_mask(self):
        for codec in MEDIA:
            with self.subTest(codec=codec):
                self.imported(codec)
                args = dict(segment_indices=[0, 1])
                old = self.query("H3", **args)
                frames = old["payload"]["frames"]
                width, height = frames[0]["receipt"]["sourceDimensions"]
                for frame in frames:
                    self.assertNotEqual(frame["receipt"]["outputJpegSha256"], FILL[width, height])
                command = ["fss-event", "privacy-mask", "declare", "--root", self.site,
                           "--site", "site:bounds", "--sensor", "sensor:site",
                           "--resolution", f"{width}x{height}", "--rect", f"0,0,{width},{height}"]
                preview = self.pkg.run(*command, cwd=self.cwd, timeout=45)
                self.assertEqual((preview.returncode, len(preview.stderr)), (0, 0))
                plan = strict_json(preview.stdout)
                self.assertEqual(snapshot(self.site), self.before)
                self.assertEqual(plan["status"], "proposed")
                self.assertEqual(plan["pixel_impact"]["newly_masked_pixels"], width * height)
                applied = self.pkg.run(*command, "--approve", plan["approval_digest"],
                                       cwd=self.cwd, timeout=45)
                self.assertEqual((applied.returncode, len(applied.stderr)), (0, 0))
                self.policy = strict_json(applied.stdout)
                self.assertEqual(self.policy["status"], "retained")
                self.assertEqual(self.policy["policy_digest"], plan["policy_digest"])
                self.before = snapshot(self.site)
                fresh = self.thresholds("H3", **args)
                self.assertGreater(fresh["inputAnchor"]["capsuleSequence"],
                                   old["inputAnchor"]["capsuleSequence"])
                self.assertNotEqual(fresh["inputAnchor"]["authorityRoot"], old["inputAnchor"]["authorityRoot"])
                self.assertNotEqual(fresh["decisionFingerprint"], old["decisionFingerprint"])
                self.assertLess(fresh["payload"]["budget"]["payloadTokens"],
                                old["payload"]["budget"]["payloadTokens"])

    def test_grants_and_consent_precede_retained_reads(self):
        self.imported("annexb")
        for level, grant, consent in (("H2", None, False), ("H2", "H3", False),
                                      ("H3", None, True), ("H3", "H2", True), ("H3", "H3", False)):
            for mcp in (False, True):
                with self.subTest(level=level, grant=grant, consent=consent, mcp=mcp):
                    reply = self.query(level, mcp=mcp, grant=grant, consent=consent, denied=True)
                    self.assertEqual(reply["errorId"], "ERR-CAPABILITY-DENIED-001")
                    self.assertFalse(any(reply["budgets"]["consumed"].values()))

    def test_reader_checks_receipts_even_with_a_fresh_payload_hash(self):
        self.imported("annexb")
        reader = self.pkg.reader
        original = self.query("H3")
        analytic = self.query("H2")
        refusal = self.query("H3", denied=True, grant=None)

        def canonical(body):
            # The two fixture projections contain only small integers and
            # exact binary fractions, and their text needs no CLI escapes.
            return json.dumps(body, ensure_ascii=False, default=float, sort_keys=True,
                              separators=(",", ":")).encode()

        for base in (original, analytic, refusal):
            self.assertEqual(sha(canonical(base["payload"])), base["payloadDigest"])

        def changed(base, path, replacement):
            with self.subTest(path=path):
                sample = deepcopy(base)
                parent = sample
                for key in path[:-1]:
                    parent = parent[key]
                self.assertFalse(parent[path[-1]] == replacement)
                parent[path[-1]] = replacement
                # Avoid testing only the outer payload hash.
                sample["payloadDigest"] = sha(canonical(sample["payload"]))
                with self.assertRaises(Rejected):
                    reader.verify(sample)

        frame = original["payload"]["frames"][0]
        data = frame["jpegBase64"]
        wrong = "B" if data[32] == "A" else "A"
        path = ["payload", "frames", 0]
        changed(original, path + ["jpegBase64"], data[:32] + wrong + data[33:])
        changed(original, path + ["receipt", "outputBytes"], frame["receipt"]["outputBytes"] + 1)
        changed(original, path + ["receipt", "privacyMaskBinding"], "sensor_policy")
        changed(original, ["warnings"], original["warnings"][1:])
        changed(original, ["proofPointers"], [])
        changed(original, ["decisionFingerprint"], sha(b"different"))
        changed(original, ["inputAnchor", "privacyEpoch"], original["inputAnchor"]["privacyEpoch"] + 1)
        changed(original, ["inputAnchor", "capsuleSequence"], original["inputAnchor"]["capsuleSequence"] - 1)
        changed(original, ["effectivePrivacyProjection", "allowedDomains", 0], "unverified")
        changed(original, ["effectivePrivacyProjection", "redactedDomains"], [])
        changed(original, ["effectiveCapabilities"], analytic["effectiveCapabilities"])
        changed(original, ["contractBasis"], analytic["contractBasis"])
        changed(original, ["budgets", "consumed", "tokens"], original["budgets"]["consumed"]["tokens"] - 1)
        changed(analytic, ["payload", "budget", "serializedBytes"], len(canonical(analytic["payload"])) - 1)
        changed(analytic, ["payload", "receipt", "receiptDigest"], original["decisionFingerprint"])
        changed(analytic, ["payload", "schema"], "fss.agent_hydration_h2.v2")
        changed(refusal, ["warnings"], ["unknown reason"])
        changed(refusal, ["effectiveCapabilities"], original["effectiveCapabilities"])
        changed(refusal, ["payload"], original["payload"])
        changed(refusal, ["errorId"], "ERR-HYDRATION-BOUNDS-001")
        self.assertTrue(reader.verify(original))
        self.assertFalse(reader.verify(refusal))

    def test_prediction_and_cache_have_different_costs(self):
        for codec in MEDIA:
            with self.subTest(codec=codec):
                self.imported(codec)
                first, second, both = (
                    self.query("H3", segment_indices=indices)["payload"] for indices in ([0], [1], [0, 1])
                )
                self.assertTrue(both["frames"] == first["frames"] + second["frames"])
                for key in ("decodeWorkUnits", "encodeWorkUnits"):
                    self.assertEqual(both["budget"][key], first["budget"][key] + second["budget"][key])
                if codec != "mjpeg":
                    self.assertGreater(second["budget"]["decodeWorkUnits"], first["budget"]["decodeWorkUnits"])
                else:
                    self.assertEqual(first["budget"]["mediaBytesRead"], both["budget"]["mediaBytesRead"])


if __name__ == "__main__":
    unittest.main()
