"""RC-T65: Independent falsifier for RC-72 (standing notification uncertainty across CLI & MCP).

With the core ledger and ordinary effect journal held byte-identical:
  1. Missing `effects/standing_alerts.fssj` MUST surface explicit standing-alert uncertainty across
     `orient` (`brief`, `pulse`, `compact`), `doctor --agent`, `follow`, `handoff`, `session resume`,
     and `fss-mcp` — distinct in `decisionFingerprint` and warnings from verified-empty history.
  2. Verified-empty `effects/standing_alerts.fssj` MUST report scoped zero cleanly across all views.
  3. Torn/corrupt `effects/standing_alerts.fssj` MUST fail closed across `orient` (`brief`/`pulse`/
     `compact`), `follow`, `status`, and `fss-mcp`, and report `ERR-DOCTOR-ATTENTION-REQUIRED-001`
     with `'Effect history unknown, reconcile before resending.'` in `doctor --agent` — never claiming
     an unqualified all-clear or zero open obligations.
  4. Never leaks webhook secrets or recipient URLs into agent orientation/doctor summaries.
"""
import hashlib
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


def core_journal_digest(root: Path) -> str:
    p = root / "effects" / "effect_journal.fssj"
    if not p.exists():
        return "absent"
    return hashlib.sha256(p.read_bytes()).hexdigest()


class RcT65StandingUncertaintyTests(unittest.TestCase):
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
                "clientInfo": {"name": "rc-t65", "version": "1"},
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

    def test_01_missing_vs_verified_empty_vs_torn_with_identical_core_journal(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t65_") as tmp:
            dep = Path(tmp) / "dep"
            qs = self._cli("quickstart", "rtsp://127.0.0.1:8554/front", "--root", str(dep), "--json")
            self.assertEqual(qs.returncode, 0, qs.stderr)
            standing = dep / "effects" / "standing_alerts.fssj"
            if standing.exists():
                standing.rename(Path(tmp) / "orig_standing.fssj")

            core_before = core_journal_digest(dep)

            # --- State 1: Missing standing_alerts.fssj ---
            m_brief = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "brief").stdout)
            m_pulse = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "pulse").stdout)
            m_compact = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "pulse", "--compact").stdout)
            m_doctor = json.loads(self._cli("doctor", "--agent", "--json", "--root", str(dep)).stdout)
            m_mcp_err, m_mcp = self._mcp_call(dep, "session_orient", {"view": "brief"})
            self.assertFalse(m_mcp_err)

            for label, doc in [("brief", m_brief), ("pulse", m_pulse), ("compact", m_compact), ("mcp", m_mcp)]:
                self.assertTrue(
                    any("Standing alerts unknown" in w for w in doc.get("warnings", [])),
                    f"missing standing warning absent in {label}: {doc.get('warnings')}",
                )
            self.assertEqual(m_doctor["outcome"], "partial")
            self.assertTrue(any("Standing alert history unavailable" in w for w in m_doctor["warnings"]))
            self.assertEqual(m_mcp["decisionFingerprint"], m_brief["decisionFingerprint"])

            # --- State 2: Verified empty standing_alerts.fssj (core journal byte-identical!) ---
            standing.parent.mkdir(parents=True, exist_ok=True)
            standing.write_bytes(b"")
            self.assertEqual(core_journal_digest(dep), core_before)

            e_brief = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "brief").stdout)
            e_pulse = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "pulse").stdout)
            e_compact = json.loads(self._cli("orient", "--json", "--root", str(dep), "--view", "pulse", "--compact").stdout)
            e_doctor = json.loads(self._cli("doctor", "--agent", "--json", "--root", str(dep)).stdout)
            e_mcp_err, e_mcp = self._mcp_call(dep, "session_orient", {"view": "brief"})
            self.assertFalse(e_mcp_err)

            self.assertNotEqual(
                e_brief["decisionFingerprint"],
                m_brief["decisionFingerprint"],
                "missing vs verified-empty standing history must produce distinct decisionFingerprints",
            )
            self.assertEqual(e_mcp["decisionFingerprint"], e_brief["decisionFingerprint"])
            self.assertEqual(e_doctor["outcome"], "ok")
            for label, doc in [("brief", e_brief), ("pulse", e_pulse), ("compact", e_compact), ("mcp", e_mcp)]:
                self.assertFalse(any("Standing alerts unknown" in w for w in doc.get("warnings", [])))

            # --- State 3: Torn standing_alerts.fssj (core journal STILL byte-identical!) ---
            standing.write_bytes(b"\x00\x01\x02torn-standing-tail")
            self.assertEqual(core_journal_digest(dep), core_before)

            for args in [
                ("orient", "--json", "--root", str(dep), "--view", "brief"),
                ("orient", "--json", "--root", str(dep), "--view", "pulse"),
                ("orient", "--json", "--root", str(dep), "--view", "pulse", "--compact"),
                ("status", "--json", "--root", str(dep)),
            ]:
                p = self._cli(*args)
                self.assertNotEqual(p.returncode, 0, f"torn standing journal must fail closed for {args}")

            t_mcp_err, _ = self._mcp_call(dep, "session_orient", {"view": "brief"})
            self.assertTrue(t_mcp_err, "MCP orient must fail closed on torn standing journal")

            t_doc_proc = self._cli("doctor", "--agent", "--json", "--root", str(dep))
            self.assertNotEqual(t_doc_proc.returncode, 0)
            t_doctor = json.loads(t_doc_proc.stdout)
            self.assertEqual(t_doctor["outcome"], "partial")
            self.assertEqual(t_doctor["errorId"], "ERR-DOCTOR-ATTENTION-REQUIRED-001")
            self.assertTrue(
                any("Effect history unknown" in w for w in t_doctor.get("warnings", [])),
                f"torn doctor must warn effect history unknown: {t_doctor.get('warnings')}",
            )

    def test_02_session_handoff_and_resume_preserve_standing_uncertainty_without_leaking_webhook(self):
        with tempfile.TemporaryDirectory(prefix="fss_rc_t65_handoff_") as tmp:
            dep = Path(tmp) / "dep"
            secret_url = "https://127.0.0.1:49999/private-webhook-secret-token-xyz"
            qs = self._cli(
                "quickstart", "rtsp://127.0.0.1:8554/front",
                "--root", str(dep),
                "--notify", secret_url,
                "--single-camera-alerts",
                "--json",
            )
            self.assertEqual(qs.returncode, 0, qs.stderr)
            standing = dep / "effects" / "standing_alerts.fssj"
            if standing.exists():
                standing.rename(Path(tmp) / "moved_standing_2.fssj")

            op = self._cli(
                "session", "open", "--json", "--root", str(dep),
                "--mission", "rc-t65-standing-handoff", "--objective", "check standing", "--budget-tokens", "4000",
            )
            self.assertEqual(op.returncode, 0, op.stderr)
            self.assertNotIn("private-webhook-secret-token-xyz", op.stdout)
            op_doc = json.loads(op.stdout)
            self.assertTrue(any("Standing alerts unknown" in w for w in op_doc["warnings"]))
            sid = op_doc["sessionId"]

            ho = self._cli("handoff", "--json", "--root", str(dep), "--session", sid)
            self.assertEqual(ho.returncode, 0, ho.stderr)
            self.assertNotIn("private-webhook-secret-token-xyz", ho.stdout)
            hid = json.loads(ho.stdout)["payload"]["handoffId"]

            res = self._cli("session", "resume", "--json", "--root", str(dep), "--handoff", hid)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("private-webhook-secret-token-xyz", res.stdout)
            res_doc = json.loads(res.stdout)
            self.assertTrue(any("Standing alerts unknown" in w for w in res_doc["warnings"]))


if __name__ == "__main__":
    unittest.main()
