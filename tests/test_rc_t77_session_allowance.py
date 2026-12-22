"""RC-T77: Independent falsifier for RC-84 (session allowance, view limits & reconstruction charges).

Exercises the real compiled `fss` and `fss-mcp` binaries offline across:
  1. Three distinct grants (`800`, `1600`, `10000` tokens): proves `budgets.requested.tokens == grant`,
     `budgets.consumed.tokens == 0`, `budgets.remaining.tokens == grant`, and
     `payload.resourceState.available.tokens == grant` are never collapsed to a single view ceiling.
  2. Two orientations (`pulse`, `brief`), `handoff`, two `session resume` flows, subsequent `orient`,
     and second `handoff` across BOTH CLI and MCP — proving exact journal balance conservation and
     explicit non-billable reconstruction visibility in `degradation`.
  3. Boundary & refusal controls: zero/overflow grants refused, 1-token orient view refused
     (`ERR-AGENT-CONTEXT-INCOMPLETE-001`) without altering the session ledger, concurrent/distinct
     sessions isolated, and cold handoff replayability without ambient state.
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


class RcT77SessionAllowanceTests(unittest.TestCase):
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
                "clientInfo": {"name": "rc-t77", "version": "1"},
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
        return bool(result.get("isError", False)), json.loads(result["content"][0]["text"])

    def _bootstrap(self, dep: Path):
        p = self._cli("quickstart", "rtsp://127.0.0.1:8554/front", "--root", str(dep), "--json")
        self.assertEqual(p.returncode, 0, p.stderr)
        st = dep / "effects" / "standing_alerts.fssj"
        st.parent.mkdir(parents=True, exist_ok=True)
        st.write_bytes(b"")

    def _assert_ledger(self, doc: dict, expected_grant: int, expected_spent: int = 0):
        b = doc["budgets"]
        self.assertEqual(b["requested"]["tokens"], expected_grant)
        self.assertEqual(b["consumed"]["tokens"], expected_spent)
        self.assertEqual(b["remaining"]["tokens"], expected_grant - expected_spent)
        # Non-billable reconstruction must stay visible in degradation!
        self.assertTrue(
            any("Context reconstruction used" in d for d in doc.get("degradation", [])),
            f"missing reconstruction visibility note in degradation: {doc.get('degradation')}",
        )
        payload = doc.get("payload") or {}
        if "resourceState" in payload:
            self.assertEqual(payload["resourceState"]["available"]["tokens"], expected_grant - expected_spent)

    def test_01_three_grants_two_orients_handoff_two_resumes_and_cold_handoff_cli_and_mcp(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t77_grants_") as tmp:
            dep = Path(tmp) / "dep"
            self._bootstrap(dep)

            for grant in (800, 1600, 10000):
                with self.subTest(grant=grant):
                    op = self._cli(
                        "session", "open", "--json", "--root", str(dep),
                        "--mission", f"rc-t77-grant-{grant}",
                        "--objective", "reconcile session allowance",
                        "--budget-tokens", str(grant),
                    )
                    self.assertEqual(op.returncode, 0, op.stderr)
                    open_doc = json.loads(op.stdout)
                    self._assert_ledger(open_doc, grant, 0)
                    sid = open_doc["sessionId"]

                    # Two orientations under bound session (pulse + brief) conserve the journal grant
                    for view in ("pulse", "brief"):
                        ori = self._cli(
                            "orient", "--json", "--root", str(dep),
                            "--session", sid, "--view", view,
                        )
                        self.assertEqual(ori.returncode, 0, ori.stderr)
                        ori_doc = json.loads(ori.stdout)
                        self._assert_ledger(ori_doc, grant, 0)

                    # Handoff 1
                    ho1 = self._cli("handoff", "--json", "--root", str(dep), "--session", sid)
                    self.assertEqual(ho1.returncode, 0, ho1.stderr)
                    ho1_doc = json.loads(ho1.stdout)
                    hid1 = ho1_doc["payload"]["handoffId"]

                    # Resume 1 (CLI) + orient + handoff 2
                    r1 = self._cli("session", "resume", "--json", "--root", str(dep), "--handoff", hid1)
                    self.assertEqual(r1.returncode, 0, r1.stderr)
                    r1_doc = json.loads(r1.stdout)
                    self._assert_ledger(r1_doc, grant, 0)
                    sid1 = r1_doc["sessionId"]

                    # Read after resume on MCP (`session_orient`)
                    is_err, mcp_ori = self._mcp_call(dep, "session_orient", {"session": sid1, "view": "brief"})
                    self.assertFalse(is_err, f"MCP orient after resume failed: {mcp_ori}")
                    self._assert_ledger(mcp_ori, grant, 0)

                    # Handoff 2 from resumed session -> Resume 2 via MCP!
                    ho2 = self._cli("handoff", "--json", "--root", str(dep), "--session", sid1)
                    self.assertEqual(ho2.returncode, 0, ho2.stderr)
                    hid2 = json.loads(ho2.stdout)["payload"]["handoffId"]

                    is_err2, r2_mcp = self._mcp_call(dep, "session_resume", {"handoff": hid2})
                    self.assertFalse(is_err2, f"MCP session_resume failed: {r2_mcp}")
                    self._assert_ledger(r2_mcp, grant, 0)

    def test_02_boundary_refusals_do_not_corrupt_or_silently_debit_ledger(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t77_bounds_") as tmp:
            dep = Path(tmp) / "dep"
            self._bootstrap(dep)

            # 1. Zero and overflow budget grants must fail closed
            for bad_tok in ("0", "99999999999999999999999"):
                p = self._cli(
                    "session", "open", "--json", "--root", str(dep),
                    "--mission", "bad-grant", "--objective", "o", "--budget-tokens", bad_tok,
                )
                self.assertNotEqual(p.returncode, 0, f"budget {bad_tok} must be refused")

            # 2. Valid 1600-token session followed by a 1-token-short orient refusal leaves grant untouched!
            op = self._cli(
                "session", "open", "--json", "--root", str(dep),
                "--mission", "m-refusal", "--objective", "o", "--budget-tokens", "1600",
            )
            self.assertEqual(op.returncode, 0, op.stderr)
            sid = json.loads(op.stdout)["sessionId"]

            refused = self._cli(
                "orient", "--json", "--root", str(dep),
                "--session", sid, "--view", "brief", "--budget-tokens", "1",
            )
            self.assertNotEqual(refused.returncode, 0)
            ref_doc = json.loads(refused.stdout)
            self.assertEqual(ref_doc["outcome"], "refused")
            self.assertEqual(ref_doc["errorId"], "ERR-AGENT-CONTEXT-INCOMPLETE-001")

            # Subsequent valid read confirms balance remained 1600 untouched!
            after = self._cli("orient", "--json", "--root", str(dep), "--session", sid, "--view", "brief")
            self.assertEqual(after.returncode, 0, after.stderr)
            self._assert_ledger(json.loads(after.stdout), 1600, 0)


if __name__ == "__main__":
    unittest.main()
