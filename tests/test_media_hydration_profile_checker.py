#!/usr/bin/env python3
"""Mutation controls for the analytic and visual read profiles."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import media_hydration_profile_checker as checker


class MediaProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in checker.FILES:
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes((ROOT / name).read_bytes())

    def detect(self, changed: dict[str, bytes], expected: str) -> None:
        for name, raw in changed.items():
            (self.root / name).write_bytes(raw)
        messages = checker.validate_media_profile(self.root)
        self.assertEqual(len(messages), 1, changed.keys())
        self.assertIn(expected, messages[0])

    def test_registered_bytes(self) -> None:
        self.assertEqual(checker.validate_media_profile(ROOT), [])

    def test_newline_is_schema_drift_even_if_json_is_equal(self) -> None:
        for name in (checker.REQUEST, checker.RESPONSE):
            with self.subTest(name=name):
                original = (ROOT / name).read_bytes()
                self.detect({name: original + b"\n"}, "SCHEMA_DIGEST")
                (self.root / name).write_bytes(original)

    def test_duplicate_key(self) -> None:
        raw = (ROOT / checker.REQUEST).read_bytes()
        self.detect({checker.REQUEST: raw.replace(b"{", b'{"type":"object",', 1)}, "duplicate")

    def test_capability_substitution(self) -> None:
        raw = (ROOT / checker.PROFILE).read_bytes()
        self.detect({checker.PROFILE: raw.replace(checker.GRANTS[0].encode(),
                                                  checker.GRANTS[1].encode(), 1)}, "grant mismatch")

    def test_common_scope_drift(self) -> None:
        # Even updating both references and Rust to the enlarged grant cannot
        # move a published generation.
        caps = json.loads((ROOT / checker.CAPABILITIES).read_bytes())
        old = caps["registryDigest"]
        caps["capabilities"][1]["scope"] = "all retained imports"
        new = checker.compute_canonical_capability_digest(caps)
        caps["registryDigest"] = new
        changes = {path: (ROOT / path).read_bytes().replace(old.encode(), new.encode())
                   for path in (checker.PROFILE, checker.SOURCE)}
        changes[checker.CAPABILITIES] = json.dumps(caps).encode()
        self.detect(changes, "original byte pin")

    def test_native_recorded_swap(self) -> None:
        profile = json.loads((ROOT / checker.PROFILE).read_bytes())
        routes = profile["routes"]
        routes[0], routes[1] = routes[1], routes[0]
        self.detect({checker.PROFILE: json.dumps(profile).encode()}, "order")

    def test_discovery_without_consent(self) -> None:
        raw = (ROOT / checker.PROFILE).read_bytes()
        self.detect({checker.PROFILE: raw.replace(
            b'"launcherVisualConsent": true', b'"launcherVisualConsent": false')},
            "original byte pin")

    def test_analytic_grant_listed_as_visual(self) -> None:
        path = "registries/CAPABILITIES.md"
        raw = (ROOT / path).read_bytes()
        self.detect({path: raw.replace(checker.GRANTS[1].encode(), checker.GRANTS[0].encode())},
                    "capability catalog drift")

    def test_rust_row_drift(self) -> None:
        raw = (ROOT / checker.SOURCE).read_bytes()
        self.detect({checker.SOURCE: raw.replace(b"|0|0|QL-", b"|0|1|QL-", 1)},
                    "operation rows")

    def test_rust_operation_pin_swap(self) -> None:
        raw = (ROOT / checker.SOURCE).read_bytes()
        recorded, native, _ = checker.check(ROOT)
        before = native["operationRegistryDigest"].encode()
        after = recorded["operationRegistryDigest"].encode()
        self.assertEqual(raw.count(before), 1)
        self.assertNotEqual(before, after)
        self.detect({checker.SOURCE: raw.replace(before, after)}, "operation digest")


if __name__ == "__main__":
    unittest.main()
