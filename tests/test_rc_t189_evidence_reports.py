"""RC-T189. Compare the complete offline report with approved event bytes."""

import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from scripts.verify_agent_reply import strict_json
from tests.installed_contract import InstalledContract

ROOT = Path(__file__).resolve().parents[1]
MOVIE = ROOT / "website/public/watch/night-digest/after-hours.mp4"
RECIPIENT = "recipient:owner-case"
AT = "112000000000:113000000000"
EXPIRY = "120000000000"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inventory(path):
    return {str(p.relative_to(path)): digest(p.read_bytes()) if p.is_file() else "directory"
            for p in sorted(path.rglob("*"))}


def prepare_disclosure(run, base):
    """Use only the recorded test clip and exact approvals issued by its owners."""
    if not hmac.compare_digest(digest(MOVIE.read_bytes()),
                               "sha256:46d6ff6b1c9459e062722f975d80d69515cd35ee8f0dffe4a32ea5129372587d"):
        raise ValueError("unknown recording")
    site = ["--root", base / "recorded", "--site", "site:juniper-house"]
    imported = run("fss-file", "import", *site, "--input", MOVIE, "--sensor", "sensor:porch",
                   "--stream", "stream:after-hours", "--media-format", "mp4avc",
                   "--receive-time-ns", "110000000000", "--capture-start-ns", "100000000000",
                   "--capture-uncertainty-ns", "1000000", "--assumed-fps", "8", "--json")
    watch = ["fss-event", "watch", *site, "--import-id", imported["import_identity"],
             "--interpretation", "ycbcr", "--zone", "porch:0,0,640,360", "--pixel-threshold", "12",
             "--threshold-sigma", "2", "--min-region-pixels", "100", "--confirmation-hits", "2",
             "--first-segment", "0", "--segment-count", "64"]
    candidate = run(*watch)["candidates"][0]
    if candidate["proposal_digest"] != "sha256:b93a47c66895ac1ba56161bcbc87ac7004c7ccb5d7d653a474908020cda5c900":
        raise ValueError("unexpected recorded proposal")
    published = run(*watch, "--approve", candidate["proposal_digest"])
    if published["published_count"] != 1 or published["alert_authorized"]:
        raise ValueError("unexpected recorded action")
    event = candidate["event_id"]
    current = run("fss-review", "show", *site, "--event-id", event)["result"]
    export = ["fss-export", "event", *site, "--event-id", event,
              "--expected-revision", current["revision_digest"], "--recipient", RECIPIENT,
              "--purpose", "Review one recorded event", "--expires-at-ns", EXPIRY]
    preview = run(*export)
    commit = run(*export, "--approve", preview["approval_digest"])
    if commit["export_root"] != preview["export_root"]:
        raise ValueError("export root changed")
    scope = ["--export-root", commit["export_root"], "--recipient", RECIPIENT, "--attested-now-ns", AT]
    portable = base / "event.fssp"
    command = ["fss-export-package", "pack", *site, *scope, "--out", portable]
    plan = run(*command)
    if portable.exists():
        raise ValueError("preview wrote package")
    run(*command, "--approve", plan["approval_digest"])
    run("fss-export-package", "verify", "--input", portable, *scope)
    return portable, scope, event, current["revision_digest"]


class Reports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = InstalledContract("fss-file", "fss-event", "fss-review", "fss-export",
                                        "fss-export-package")

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="t189-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.work = self.base / "outside"
        self.work.mkdir()
        self.calls = []

    def invoke(self, name, *args, code=0, file_limit=None):
        start = time.monotonic_ns()
        measured = None
        if (os.environ.get("FSS_TRACE_REPORT") == "1" and name == "fss"
                and args[0] == "export-evidence" and file_limit is None):
            p, measured = self.measured_report(*args)
        else:
            p = self.package.run(name, *args, cwd=self.work, timeout=240, file_limit=file_limit)
        self.calls.append(dict(tool=name, action=args[0], elapsed_ns=time.monotonic_ns()-start,
                               exit=p.returncode, stdout=len(p.stdout), stderr=len(p.stderr),
                               out=digest(p.stdout), err=digest(p.stderr), process_io=measured))
        self.assertEqual(p.returncode, code, (name, args[0], p.stderr[:160], p.stdout[:140]))
        self.assertFalse(p.stderr)
        doc = strict_json(p.stdout)
        if name == "fss" and args[0] == "export-evidence":
            self.calls[-1].update(mode=doc.get("action"), error=doc.get("errorId", doc.get("error_id")),
                                  media=doc.get("rawMediaIncluded"), bytes=doc.get("bytes"),
                                  export=doc.get("exportRoot"), manifest=doc.get("manifestDigest"))
        return doc

    def measured_report(self, *args):
        self.package.check()
        with tempfile.TemporaryDirectory(prefix="report-cost-") as private:
            log = Path(private) / "counts"
            # Count returned bytes including the loader. Never record payload contents.
            result = subprocess.run(
                ["/usr/bin/strace", "-qq", "-f", "-s", "0", "-e",
                 "trace=read,write,readv,writev,pread64,pwrite64,connect,sendto",
                 "-o", log, "--", self.package.bins / "fss", *args],
                cwd=self.work, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                env=dict(PATH="", HOME=str(self.work), LC_ALL="C"),
            )
            self.package.check()
            io = dict(read=0, write=0, read_calls=0, write_calls=0)
            for line in log.read_text().splitlines():
                self.assertNotRegex(line, r"\b(connect|sendto)\(")
                matched = re.search(r"\b(p?read|p?write)(?:v|64)?(?:\(| resumed>).* = (\d+)$", line)
                if matched:
                    key = matched[1].lstrip("p")
                    io[key] += int(matched[2])
                    io[key + "_calls"] += 1
            self.assertGreater(io["read"], 0)
            self.assertGreaterEqual(io["write"], len(result.stdout))
            return result, io

    def tearDown(self):
        self.package.check()
        self.assertEqual(list(self.work.iterdir()), [])
        print(json.dumps(dict(case=self._testMethodName, programs=self.package.programs,
                              bundle=self.package.pin, calls=self.calls), sort_keys=True), flush=True)

    def test_an_unapproved_site_never_becomes_an_export(self):
        site = self.base / "site"
        media = ROOT / "tests/fixtures/media/mjpeg/mjpeg_clean_3frames.mjpeg"
        self.invoke("fss-file", "import", "--root", site, "--site", "site:test", "--input", media,
                    "--sensor", "sensor:one", "--stream", "stream:one", "--receive-time-ns",
                    "5000000000", "--media-format", "mjpeg", "--json")
        before = inventory(self.base)
        out = self.base / "report"
        for event in ([], ["--event-id", "event:never-recorded"]):
            doc = self.invoke("fss", "export-evidence", "--root", site, "--out", out,
                              *event, "--json", code=1)
            self.package.reader.validators["cli_diagnostic.v1.json"].validate(doc)
            self.assertFalse(doc["effect_started"])
            self.assertIn("fss-export", doc["recovery_hint"])
            self.assertEqual(inventory(self.base), before)
            self.assertFalse(out.exists())
        old = self.base / "legacy"
        old.mkdir()
        (old / "manifest.json").write_text('{"format":"fss-court-evidence-bundle/v1"}')
        legacy = self.invoke("fss", "export-evidence", "--verify", old, "--json", code=5)
        self.assertFalse(legacy["verified"])
        self.assertIn("private", legacy["recoveryHint"])

    def test_approved_metadata_with_site_offline(self):
        portable, scope, event, revision = prepare_disclosure(self.invoke, self.base)
        self.assertFalse(self.invoke("fss", "export-evidence", "--verify", portable.parent,
                                     "--json", *scope, code=5)["verified"])
        site = self.base / "recorded"
        before = inventory(site)
        site.rename(self.base / "offline")
        payload = portable.read_bytes()
        self.assertEqual(payload[:8], b"FSSXPK01")
        self.assertEqual("sha256:" + payload[12:44].hex(), scope[1])
        self.assertEqual(hashlib.sha256(payload[:-32]).digest(), payload[-32:])
        self.check_report(portable, payload, scope, event, revision)
        self.assertEqual(inventory(self.base / "offline"), before)

    def check_report(self, portable, payload, scope, event, revision):
        out = self.base / "report"
        report = ["fss", "export-evidence", "--json"]
        create = [*report, "--input", portable, "--out", out]
        proposal = self.invoke(*create, *scope, "--event-id", event)
        self.assertFalse(out.exists())
        self.assertFalse(proposal["rawMediaIncluded"])
        self.assertEqual(proposal["eventRevisionDigest"], revision)
        self.assertEqual((proposal["recipient"], proposal["expiresAtNs"]), (RECIPIENT, EXPIRY))
        self.assertFalse(proposal["verified"])
        self.assertEqual(proposal["action"], "preview")
        self.assertEqual(proposal["exportRoot"], scope[1])
        approval = ["--approve", proposal["approvalDigest"]]
        invalid = [scope[:1]+["sha256:"+"1"*64]+scope[2:],
                   scope[:3]+["recipient:other"]+scope[4:],
                   scope[:-1]+["119000000000:"+EXPIRY], scope+["--event-id","event:other"],
                   scope+["--whole-source","yes"]]
        for opts in invalid:
            self.invoke(*create, *opts, *approval, code=1)
            self.assertFalse(out.exists())
        self.invoke(*create, *scope, "--event-id", event, "--approve", "sha256:"+"f"*64, code=1)
        self.assertFalse(out.exists())
        another = self.base / "other"
        self.invoke(*create[:-1], another, *scope, "--event-id", event, *approval, code=1)
        self.assertFalse(another.exists())
        cmd = [*create, *scope, "--event-id", event, *approval]
        failed = self.invoke(*cmd, code=1, file_limit=4)
        self.package.reader.validators["cli_diagnostic.v1.json"].validate(failed)
        self.assertEqual(failed["error_id"], "ERR-EVIDENCE-EXPORT-001")
        self.assertTrue(failed["effect_started"])
        self.assertEqual(failed["recovery_class"], "reconciliation_required")
        self.assertFalse(failed["retryable"])
        self.assertIn("partial", failed["recovery_hint"])
        self.assertFalse((out / "COMPLETE.json").exists())
        partial = inventory(out)
        self.assertTrue(partial)
        self.assertFalse(self.invoke(*report, "--verify", out, *scope, code=5)["verified"])
        self.assertFalse(self.invoke(*cmd, code=1)["effect_started"])
        self.assertEqual(inventory(out), partial)
        out.rename(self.base / "incomplete")
        made = self.invoke(*cmd)
        self.assertEqual(made["manifestDigest"], proposal["manifestDigest"])
        self.assertFalse(made["signerAuthenticated"])
        self.assertFalse(made["rawMediaIncluded"])
        actual = inventory(out)
        self.assertEqual(set(actual), {"event.fssp", "record.json", "report.html", "report.pdf",
            "report.md", "merkle_tree.json", "coverage_timeline.json", "privacy_mask_proof.json",
            "manifest.json", "signature.ed25519", "verifying_key.hex", "COMPLETE.json",
            "COMPLETE.json.pending"})
        self.assertEqual(actual["COMPLETE.json"], actual["COMPLETE.json.pending"])
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        for child in out.iterdir():
            self.assertEqual(stat.S_IMODE(child.stat().st_mode), 0o600)
            raw = child.read_bytes()
            self.assertNotIn(b"sensor:porch", raw)
            self.assertNotIn(b"stream:after-hours", raw)
            self.assertNotIn(MOVIE.read_bytes()[:512], raw)
        self.assertEqual((out / "event.fssp").read_bytes(), payload)
        for name in ("report.md", "report.html", "report.pdf"):
            report_bytes = (out / name).read_bytes()
            self.assertIn(event.encode(), report_bytes, name)
            self.assertIn(revision.encode(), report_bytes, name)
            self.assertIn(EXPIRY.encode(), report_bytes, name)
        record = strict_json((out / "record.json").read_bytes())
        self.assertEqual((record["event_id"], record["event_revision_digest"]), (event, revision))
        self.assertEqual(record["recipient"], RECIPIENT)
        self.assertFalse(record["raw_media_included"])
        manifest = strict_json((out / "manifest.json").read_bytes())
        self.assertEqual(actual["manifest.json"], made["manifestDigest"])
        self.assertEqual(manifest["exportRoot"], scope[1])
        for item in manifest["files"]:
            self.assertEqual(item["sha256"], actual[item["path"]])
            self.assertEqual(item["bytes"], (out/item["path"]).stat().st_size)
        tree = strict_json((out / "merkle_tree.json").read_bytes())
        self.assertEqual(tree["merkleRoot"], digest(b"\x00"+payload))
        self.assertEqual(manifest["merkleRoot"], tree["merkleRoot"])
        coverage = strict_json((out / "coverage_timeline.json").read_bytes())
        self.assertFalse(coverage["absenceClaimsCertified"])
        self.assertEqual(coverage["gaps"], "unknown")
        privacy = strict_json((out / "privacy_mask_proof.json").read_bytes())
        self.assertFalse(privacy["maskApplicationVerified"])
        self.assertFalse(privacy["rawMediaIncluded"])
        self.assertEqual(privacy["appliedRedactionTransform"], "none")
        inode = (out / "COMPLETE.json").stat().st_ino
        self.assertTrue(self.invoke(*cmd)["alreadyPresent"])
        self.assertEqual((out / "COMPLETE.json").stat().st_ino, inode)
        self.assertEqual(inventory(out), actual)
        portable.rename(self.base / "offline.fssp")
        recipient = self.base / "recipient"
        out.rename(recipient)
        verify = [*report, "--verify", recipient]
        answer = self.invoke(*verify, *scope)
        self.assertLess(self.calls[-1]["elapsed_ns"], 5_000_000_000)
        self.assertTrue(answer["verified"])
        self.assertTrue(answer["signatureValid"])
        self.assertFalse(answer["currentDeploymentStateChecked"])
        self.assertFalse(answer["signerAuthenticated"])
        self.assertEqual(answer["manifestDigest"], made["manifestDigest"])
        for opts in [[], *invalid]:
            self.assertFalse(self.invoke(*verify, *opts, code=5)["verified"])
        self.assertEqual(inventory(recipient), actual)
        (recipient / "unrelated").write_bytes(b"not approved")
        self.assertFalse(self.invoke(*verify, *scope, code=5)["verified"])
        (recipient / "unrelated").rename(self.base / "parked")
        for name in sorted(actual):
            path = recipient / name
            raw = path.read_bytes()
            path.write_bytes(raw[:-1])
            self.assertFalse(self.invoke(*verify, *scope, code=5)["verified"], name)
            path.write_bytes(raw)
        self.assertEqual(inventory(recipient), actual)
        self.assertTrue(self.invoke(*verify, *scope)["verified"])
