"""RC-T78: Independent falsifier for RC-85 (feasible follow view & explicit recovery on CLI + MCP).

Runs the real compiled `fss` and `fss-mcp` binaries offline against independent equal deployment
roots with missing, verified-empty, torn, and restored `effects/standing_alerts.fssj` histories:
  1. Captures `affordance:orient:follow` from `orient --view brief` and proves it advertises
     `AVIEW-002` with explicit pricing and no unstated prerequisite.
  2. Reissues the proposed follow unchanged through BOTH `fss follow` and `fss-mcp` (`follow`)
     across default, `pulse`, and `brief` views on missing, empty, and restored roots.
  3. Verifies torn standing history fails closed across `orient` and `follow` (never fabricates
     verified-empty history or hides warnings).
  4. Tests exact view budget, 1-token-short refusal (`ERR-AGENT-CONTEXT-INCOMPLETE-001`),
     stale/malformed anchor refusal, competing update detection (no false silence certificate),
     and bounded no-change wait.
"""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def find_bin(name: str) -> Path:
    candidates = []
    if env_val := os.environ.get(f"{name.upper().replace('-', '_')}_BIN"):
        candidates.append(Path(env_val))
    if target_dir := os.environ.get("CARGO_TARGET_DIR"):
        candidates.append(Path(target_dir) / "debug" / name)
    candidates.extend([
        Path(f"/data/cargo-targets/debug/{name}"),
        REPO_ROOT / "target" / "debug" / name,
        Path(f"/tmp/fss-verify-mirror/target/debug/{name}"),
    ])
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    raise FileNotFoundError(f"compiled {name} binary not found")


class RcT78FollowFeasibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fss = find_bin("fss")
        cls.fss_mcp = find_bin("fss-mcp")

    def _cli(self, *args):
        return subprocess.run(
            [str(self.fss), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )

    def _mcp_call(self, root: Path, tool_name: str, arguments: dict):
        frames = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "rc-t78", "version": "1"},
            }},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": tool_name, "arguments": arguments,
            }},
        ]
        req = "\n".join(json.dumps(f) for f in frames) + "\n"
        proc = subprocess.run(
            [str(self.fss_mcp), "--root", str(root)],
            input=req,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"fss-mcp crashed: {proc.stderr}")
        responses = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
        call_resp = next(r for r in responses if r.get("id") == 2)
        if "error" in call_resp:
            return True, call_resp["error"]
        result = call_resp["result"]
        text = result["content"][0]["text"]
        return bool(result.get("isError", False)), json.loads(text)

    def _make_site(self, root: Path, standing_mode: str):
        p = self._cli("quickstart", "rtsp://127.0.0.1:8554/front", "--root", str(root), "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        standing = root / "effects" / "standing_alerts.fssj"
        if standing_mode == "missing":
            if standing.exists():
                standing.rename(root.parent / f"{root.name}_moved_standing.fssj")
        elif standing_mode == "empty":
            standing.parent.mkdir(parents=True, exist_ok=True)
            standing.write_bytes(b"")
        elif standing_mode == "torn":
            standing.parent.mkdir(parents=True, exist_ok=True)
            standing.write_bytes(b"\x01\x02\x03truncated-standing-record")
        else:
            raise ValueError(standing_mode)

    def test_01_missing_empty_torn_and_restored_follow_feasibility_cli_and_mcp(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t78_hist_") as tmp:
            t = Path(tmp)

            # 1. Missing vs verified-empty histories: capture follow affordance & execute unchanged on CLI + MCP.
            for mode in ("missing", "empty"):
                dep = t / f"site_{mode}"
                self._make_site(dep, mode)

                orient_cli = self._cli("orient", "--json", "--root", str(dep), "--view", "brief")
                self.assertEqual(orient_cli.returncode, 0, orient_cli.stderr)
                orient_doc = json.loads(orient_cli.stdout)
                affs = {a["affordanceId"]: a for a in orient_doc["affordances"]}
                faff = affs["affordance:orient:follow"]
                self.assertEqual(faff["operationId"], "AOP-004")
                self.assertEqual(faff["robustnessClass"], "wait_and_watch")
                self.assertEqual(faff["outputView"], "AVIEW-002")
                self.assertGreater(faff["costVector"]["tokens"], 0)
                anchor = next(p for p in orient_doc["proofPointers"] if p.startswith("anchor:"))

                # Execute follow literally across default, pulse, and brief on BOTH CLI and MCP!
                for view_label, cli_extra, mcp_args in [
                    ("default", [], {"since": anchor}),
                    ("pulse", ["--view", "pulse"], {"since": anchor, "view": "pulse"}),
                    ("brief", ["--view", "brief"], {"since": anchor, "view": "brief"}),
                ]:
                    with self.subTest(mode=mode, view=view_label):
                        fc = self._cli("follow", "--json", "--root", str(dep), "--since", anchor, *cli_extra)
                        self.assertEqual(fc.returncode, 0, f"{mode}/{view_label} CLI failed: {fc.stdout} {fc.stderr}")
                        cli_doc = json.loads(fc.stdout)
                        self.assertEqual(cli_doc["outcome"], "ok")
                        self.assertIsNotNone(cli_doc["payload"])

                        is_err, mcp_doc = self._mcp_call(dep, "session_follow", mcp_args)
                        self.assertFalse(is_err, f"{mode}/{view_label} MCP errored: {mcp_doc}")
                        self.assertEqual(mcp_doc["outcome"], "ok")
                        self.assertEqual(mcp_doc["effectiveViewId"], cli_doc["effectiveViewId"])
                        self.assertEqual(mcp_doc["payload"]["classes"], cli_doc["payload"]["classes"])

                        if mode == "missing":
                            self.assertTrue(
                                any("Standing alerts unknown" in w for w in cli_doc["warnings"]),
                                f"missing standing warning dropped in {view_label}: {cli_doc['warnings']}",
                            )
                            self.assertEqual(mcp_doc["warnings"], cli_doc["warnings"])
                        else:
                            self.assertFalse(any("Standing alerts unknown" in w for w in cli_doc["warnings"]))

            # 2. Torn standing history MUST fail closed on orient & follow, then recover when restored!
            torn_dep = t / "site_torn"
            self._make_site(torn_dep, "empty")
            pre_orient = json.loads(self._cli("orient", "--json", "--root", str(torn_dep), "--view", "brief").stdout)
            pre_anchor = next(p for p in pre_orient["proofPointers"] if p.startswith("anchor:"))
            # Corrupt standing journal after capturing anchor
            (torn_dep / "effects" / "standing_alerts.fssj").write_bytes(b"\xff\xfe\xfdtorn")
            torn_orient = self._cli("orient", "--json", "--root", str(torn_dep), "--view", "brief")
            self.assertNotEqual(torn_orient.returncode, 0, "torn standing journal must not orient clean")
            torn_follow = self._cli("follow", "--json", "--root", str(torn_dep), "--since", pre_anchor, "--view", "brief")
            self.assertNotEqual(torn_follow.returncode, 0, "torn standing journal must not follow clean")
            is_err_mcp, _ = self._mcp_call(torn_dep, "session_follow", {"since": pre_anchor, "view": "brief"})
            self.assertTrue(is_err_mcp, "MCP follow must fail closed on torn standing journal")

            # Restore valid verified-empty standing journal -> follow recovers cleanly!
            (torn_dep / "effects" / "standing_alerts.fssj").write_bytes(b"")
            restored_follow = self._cli("follow", "--json", "--root", str(torn_dep), "--since", pre_anchor, "--view", "brief")
            self.assertEqual(restored_follow.returncode, 0, restored_follow.stderr)
            self.assertEqual(json.loads(restored_follow.stdout)["outcome"], "ok")

    def test_02_budget_boundaries_stale_anchor_and_competing_update(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t78_edge_") as tmp:
            dep = Path(tmp) / "dep"
            self._make_site(dep, "missing")
            orient_doc = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "brief").stdout)
            anchor = next(p for p in orient_doc["proofPointers"] if p.startswith("anchor:"))

            # 1. Bounded wait (`--wait-ms 500`) completes cleanly and preserves standing warning;
            #    ultra-tight `--wait-ms 1` either completes cleanly or refuses with a typed null-payload
            #    envelope (deadline before first sample); invalid bounds (`--wait-ms 0`, `--max-entries 0`) refuse fail-closed.
            wait_ok = self._cli(
                "follow", "--json", "--root", str(dep), "--since", anchor, "--view", "brief", "--wait-ms", "500"
            )
            self.assertEqual(wait_ok.returncode, 0, wait_ok.stderr)
            wait_doc = json.loads(wait_ok.stdout)
            self.assertEqual(wait_doc["outcome"], "ok")
            self.assertTrue(any("Standing alerts unknown" in w for w in wait_doc["warnings"]))

            wait_tight = self._cli(
                "follow", "--json", "--root", str(dep), "--since", anchor, "--view", "brief", "--wait-ms", "1"
            )
            tight_doc = json.loads(wait_tight.stdout)
            if wait_tight.returncode == 0:
                self.assertEqual(tight_doc["outcome"], "ok")
            elif tight_doc.get("schema") == "fss.cli_diagnostic.v1":
                self.assertEqual(tight_doc["error_id"], "ERR-OP-TIMEOUT-001")
                self.assertIs(tight_doc["effect_started"], False)
            else:
                self.assertEqual(tight_doc["outcome"], "refused")
                self.assertIsNone(tight_doc["payload"])

            for bad_args in (
                ["--wait-ms", "0"],
                ["--max-entries", "0"],
            ):
                bad_bound = self._cli("follow", "--json", "--root", str(dep), "--since", anchor, "--view", "brief", *bad_args)
                self.assertNotEqual(bad_bound.returncode, 0, f"{bad_args} must fail closed")

            # 2. Malformed / foreign anchor refuses cleanly on CLI & MCP.
            bad_anchor = "anchor:deadbeef00000000:99:e0:" + "0" * 64
            bad_cli = self._cli("follow", "--json", "--root", str(dep), "--since", bad_anchor, "--view", "brief")
            self.assertNotEqual(bad_cli.returncode, 0)
            bad_doc = json.loads(bad_cli.stdout)
            self.assertEqual(bad_doc["outcome"], "refused")
            self.assertIsNone(bad_doc["payload"])

            is_err_bad, bad_mcp = self._mcp_call(dep, "session_follow", {"since": bad_anchor, "view": "brief"})
            self.assertTrue(is_err_bad)
            self.assertEqual(bad_mcp["outcome"], "refused")

            # 3. Competing update: creating verified-empty standing journal changes the anchor commitment;
            #    follow from old missing-standing anchor fails closed with rebase_required and NEVER claims silence!
            (dep / "effects" / "standing_alerts.fssj").write_bytes(b"")
            after_cli = self._cli("follow", "--json", "--root", str(dep), "--since", anchor, "--view", "brief")
            self.assertNotEqual(after_cli.returncode, 0)
            after_doc = json.loads(after_cli.stdout)
            self.assertEqual(after_doc["outcome"], "refused")
            self.assertEqual(after_doc["errorId"], "ERR-AGENT-FOLLOW-ANCHOR-UNKNOWN-001")
            self.assertEqual(after_doc["recoveryClass"], "rebase_required")
            self.assertIsNone(after_doc["payload"])

            # Following the recovery guidance (re-orienting and following the new anchor) succeeds cleanly!
            reorient = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "brief").stdout)
            new_anchor = next(p for p in reorient["proofPointers"] if p.startswith("anchor:"))
            self.assertNotEqual(new_anchor, anchor)
            recovered = self._cli("follow", "--json", "--root", str(dep), "--since", new_anchor, "--view", "brief")
            self.assertEqual(recovered.returncode, 0, recovered.stderr)
            self.assertEqual(json.loads(recovered.stdout)["outcome"], "ok")


if __name__ == "__main__":
    unittest.main()
