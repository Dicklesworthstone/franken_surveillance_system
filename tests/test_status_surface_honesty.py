#!/usr/bin/env python3
"""RC-03 / RC-T01: 6-Surface Status Honesty Cross-Check.

Verifies that all 6 public status surfaces agree honestly and never inflate
unverified capabilities to `qualified` without a verified passing
`qualification-receipt.json` retained on `HEAD`:
  1. `crates/fss-cli/src/fss_cmd.rs` (`fss capabilities --json`, live binary when built)
  2. `website/public/capabilities.json` (plus `scripts/verify_website_showcase.py` negative test)
  3. `README.md`
  4. `ROADMAP.md`
  5. `IMPLEMENTATION_STATUS.md`
  6. `architecture/{claims,release_qualification,readiness_dimensions,capabilities}.json`

Emits 14-field structured JSONL records when `FSS_TEST_LOG_DIR` is set.
Zero external dependencies (Python stdlib only).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_website_showcase as vws  # noqa: E402


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _emit_jsonl(test_name: str, step_id: str, outcome: str, detail: str, input_digest: str, output_digest: str, latency_ms: int = 0, error_code: str = "") -> None:
    log_dir = os.environ.get("FSS_TEST_LOG_DIR")
    if not log_dir:
        return
    p = Path(log_dir)
    p.mkdir(parents=True, exist_ok=True)
    log_file = p / f"rc_t01_status_honesty_{os.getpid()}.jsonl"
    rec = {
        "ts_ms": int(time.time() * 1000),
        "bead_id": "RC-T01",
        "test_name": test_name,
        "step_id": step_id,
        "correlation_id": f"rc-t01:{test_name}:{step_id}",
        "plane": "authority",
        "seed": 20261212,
        "latency_ms": latency_ms,
        "obligations_open": 0,
        "input_digest": input_digest,
        "output_digest": output_digest,
        "outcome": outcome,
        "error_code": error_code,
        "detail": detail,
    }
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


class TestSixSurfaceStatusHonesty(unittest.TestCase):
    def test_1_capabilities_json_has_zero_ghost_paths_and_honest_status(self) -> None:
        t0 = time.monotonic()
        cap_path = ROOT / "website/public/capabilities.json"
        raw = cap_path.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
        caps = doc["capabilities"]
        self.assertEqual(caps["status"], "reference_implementation_unqualified")
        self.assertEqual(caps["qualified"], [])
        self.assertEqual(doc["badge_summary"]["qualified_count"], 0)
        self.assertEqual(doc["badge_summary"]["implemented_count"], len(caps["implemented"]))
        self.assertEqual(doc["badge_summary"]["partial_count"], len(caps["partial"]))
        self.assertEqual(doc["badge_summary"]["not_implemented_count"], len(caps["not_implemented"]))
        # Zero dangling macOS target/test-logs ghost pointers anywhere in proof_receipts.
        for key, entry in (doc.get("proof_receipts") or {}).items():
            rel = entry.get("path", "")
            self.assertFalse(rel.startswith("target/test-logs/"), f"ghost path in proof_receipts.{key}: {rel}")
            self.assertTrue((ROOT / rel).is_file(), f"broken path in proof_receipts.{key}: {rel}")
        _emit_jsonl(
            "test_1_capabilities_json",
            "capabilities_honesty",
            "pass",
            f"status={caps['status']} qualified=0 implemented={len(caps['implemented'])}",
            _sha256_bytes(raw),
            doc["capabilities_sha256"],
            int((time.monotonic() - t0) * 1000),
        )

    def test_2_live_fss_binary_matches_website_capabilities_verbatim(self) -> None:
        t0 = time.monotonic()
        try:
            fss_bin = vws.find_fss_binary()
        except FileNotFoundError:
            if os.environ.get("FSS_BIN"):
                raise
            self.skipTest("compiled `fss` binary not built yet; build fss-cli first")
        proc = subprocess.run(
            [str(fss_bin), "capabilities", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        live_caps = json.loads(proc.stdout.strip())
        self.assertEqual(live_caps["status"], "reference_implementation_unqualified")
        self.assertEqual(live_caps["qualified"], [])
        errors, stats = vws.verify_capabilities_json()
        self.assertEqual(errors, [], f"verify_capabilities_json failed: {errors}")
        public = vws.catalog.decode(vws.CAPABILITIES_JSON.read_bytes())
        expected = dict(public["capabilities"], buildProvenance=live_caps["buildProvenance"])
        self.assertEqual(proc.stdout.removesuffix("\n").encode(), vws.catalog.encode(expected))
        self.assertEqual(stats["build_provenance"], live_caps["buildProvenance"])
        self.assertEqual(stats["recorded_catalog_sha256"], public["capabilities_sha256"])
        self.assertEqual(stats["live_catalog_sha256"], vws.catalog.digest(vws.catalog.encode(expected)))
        _emit_jsonl(
            "test_2_live_fss_capabilities",
            "verified_identity_and_exact_catalog",
            "pass",
            f"fss_bin={fss_bin} implemented={stats['implemented_count']} qualified=0",
            _sha256_bytes(fss_bin.read_bytes()),
            _sha256_bytes(proc.stdout.encode("utf-8")),
            int((time.monotonic() - t0) * 1000),
        )

    def test_catalog_capture_limits_apply_before_launch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for path, command, reason in (
                (Path("fss"), ["capabilities", "--json"], "absolute_binary_required"),
                (ROOT / "unused", ["--help"], "catalog_command_required"),
                (ROOT / "unused", ["capabilities", "--json", "--evidence", "--help"],
                 "catalog_command_required"),
            ):
                with self.subTest(command=command), self.assertRaisesRegex(ValueError, reason):
                    with vws.catalog.capture_reply(path, directory, command, 1 << 62, 1024):
                        self.fail("invalid command admitted")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_stale_catalog_rejected_even_when_cli_output_and_digest_match(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            original = vws.CAPABILITIES_JSON
            self.addCleanup(setattr, vws, "CAPABILITIES_JSON", original)
            doc = json.loads(original.read_bytes())
            vws.CAPABILITIES_JSON = Path(td) / "capabilities.json"
            for name in vws.CATALOG_FILES:
                with self.subTest(name=name):
                    altered = dict(doc["catalog_sources_sha256"])
                    altered[name] = _sha256_bytes(b"old")
                    vws.CAPABILITIES_JSON.write_text(json.dumps(dict(doc, catalog_sources_sha256=altered)))
                    errors, _ = vws.verify_capabilities_json()
                    self.assertIn(f"stale or missing capability catalog source: {name}", errors)

    def test_3_broken_proof_receipt_path_fails_verify_website_showcase_closed(self) -> None:
        t0 = time.monotonic()
        orig_cap = vws.CAPABILITIES_JSON
        with tempfile.TemporaryDirectory(prefix="rc-t01-bad-cap-") as td:
            tampered = Path(td) / "capabilities.json"
            doc = json.loads(orig_cap.read_text(encoding="utf-8"))
            doc["proof_receipts"] = {
                "ghost": {
                    "path": "target/test-logs/nonexistent-macos-ghost.json",
                    "sha256": "sha256:" + "0" * 64,
                }
            }
            tampered.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            try:
                vws.CAPABILITIES_JSON = tampered
                errors, _ = vws.verify_capabilities_json()
            finally:
                vws.CAPABILITIES_JSON = orig_cap
            self.assertTrue(
                any("target missing" in e or "Could not locate" in e for e in errors),
                f"expected broken proof_receipts path to fail closed, got: {errors}",
            )
            _emit_jsonl(
                "test_3_broken_receipt_path",
                "fail_closed_ghost_path",
                "pass",
                f"rejected broken proof_receipts path ({len(errors)} error(s))",
                _sha256_bytes(tampered.read_bytes()),
                _sha256_bytes(json.dumps(errors).encode("utf-8")),
                int((time.monotonic() - t0) * 1000),
            )

    def test_4_readme_roadmap_impl_status_and_architecture_do_not_contradict(self) -> None:
        t0 = time.monotonic()
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        roadmap = (ROOT / "ROADMAP.md").read_text(encoding="utf-8")
        impl = (ROOT / "IMPLEMENTATION_STATUS.md").read_text(encoding="utf-8")
        claims_proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "claim_proof_bundle_checker.py"), "--json"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(claims_proc.returncode, 0, claims_proc.stderr)
        claims_doc = json.loads(claims_proc.stdout)
        self.assertEqual(claims_doc.get("verifiedClaims", 0), 0)

        # Ensure none of the prose surfaces falsely claim `locally qualified on darwin-arm64` or stale `49 qualified`.
        for name, text in (("README.md", readme), ("ROADMAP.md", roadmap), ("IMPLEMENTATION_STATUS.md", impl[:3500])):
            self.assertNotIn("locally qualified on `darwin-arm64`", text, f"stale macOS claim in {name}")
            self.assertNotIn("locally_qualified_darwin_arm64", text, f"stale macOS status in {name}")

        self.assertIn("reference_implementation_unqualified", readme)
        self.assertIn("reference_implementation_unqualified", impl[:2000])
        self.assertIn("0` retained `qualified` claims", roadmap)
        self.assertIsNone(re.search(r"27/27 registered algorithms", roadmap))

        _emit_jsonl(
            "test_4_six_surface_consistency",
            "prose_vs_machine_registries",
            "pass",
            "all 6 status surfaces agree: reference_implementation_unqualified, 0 qualified claims",
            _sha256_bytes(claims_proc.stdout.encode("utf-8")),
            _sha256_bytes(b"6-surface-consistent"),
            int((time.monotonic() - t0) * 1000),
        )


if __name__ == "__main__":
    unittest.main()
