#!/usr/bin/env python3
"""Unit and adversarial fixture closure tests for DEP-CLASS-F3 (fss-x4a.30.88.19)."""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER = REPO_ROOT / "scripts" / "dep_class_f3_verifier.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import dep_class_f3_verifier as mod  # noqa: E402


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(VERIFIER), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def build_minimal_clean_repo(dst: Path) -> None:
    for rel in (
        "Cargo.toml",
        "Cargo.lock",
        "DEPENDENCY_CONSTITUTION.md",
        "docs/DEPENDENCY_CONSTITUTION.md",
        "architecture/dependency_constitution.json",
        "architecture/dependencies.json",
        "architecture/dependency_allowlist.toml",
        "registries/DEPENDENCIES.md",
        "crates/fss-core/Cargo.toml",
        "crates/fss-ledger/Cargo.toml",
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    for crate in ("fss-core", "fss-ledger", "fss-object", "fss-publication"):
        src_dir = dst / "crates" / crate / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "lib.rs").write_text(
            "#![forbid(unsafe_code)]\n// serde Serialize must not define durable bytes\npub fn ok() -> u8 { 1 }\n",
            encoding="utf-8",
        )


class TestDepClassF3Fundamental(unittest.TestCase):
    def test_01_live_repo_passes_with_real_cargo_metadata_and_bundle_verified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_live_") as tmp:
            bdir = Path(tmp) / "bundle"
            r1 = run_cli(
                "verify",
                "--authority", "qual-dep-class-f3-live",
                "--generation", "3",
                "--expected-generation", "3",
                "--bundle-dir", str(bdir),
                "--surface", "cli",
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stdout + r1.stderr)
            doc = json.loads(r1.stdout)
            self.assertTrue(doc["ok"])
            self.assertEqual(doc["verdict"], "pass")
            self.assertEqual(doc["state"], "verified")
            self.assertEqual(doc["findings"], [])
            census = doc["fundamentalCensus"]
            self.assertEqual(
                census["f3RegistryRows"],
                ["DEP-CLOSURE-001", "DEP-EXCEPTION-001", "DEP-FUND-001"],
            )
            self.assertIn("fss-ndxis", census["pendingOwnerDecisionsPreserved"])
            self.assertEqual(census["forbiddenConvenienceCratesFound"], [])
            self.assertEqual(census["unadmittedDirectExceptionsFound"], [])
            self.assertEqual(census["serdeDurableDeriveHits"], [])
            self.assertGreater(census["durableFilesScanned"], 0)
            self.assertTrue(doc["negativeControls"]["ok"])
            self.assertEqual(doc["negativeControls"]["fired"], 6)
            self.assertEqual(doc["negativeControls"]["total"], 6)

            for fname in mod.BUNDLE_FILES:
                self.assertTrue((bdir / fname).is_file(), f"missing bundle file {fname}")

            vb = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vb.returncode, 0, msg=vb.stdout + vb.stderr)
            vb_doc = json.loads(vb.stdout)
            self.assertTrue(vb_doc["ok"])
            self.assertEqual(vb_doc["state"], "verified")
            self.assertEqual(vb_doc["errors"], [])

    def test_02_adversarial_forbidden_convenience_and_unadmitted_exception_crates(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_crates_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)
            clean_findings: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(base, clean_findings, metadata={"packages": []})
            self.assertEqual(clean_findings, [])

            # 1. Forbidden convenience crate (`clap`) in resolved metadata -> refused.
            f_clap: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(
                base,
                f_clap,
                metadata={"packages": [{"name": "clap", "version": "4.5.0"}]},
            )
            self.assertIn("ERR-DEP-F3-CONVENIENCE-CRATE-001", [f["code"] for f in f_clap])

            # 2. Forbidden HTTP client crate (`reqwest`) in resolved metadata -> refused.
            f_req: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(
                base,
                f_req,
                metadata={"packages": [{"name": "reqwest", "version": "0.12.0"}]},
            )
            self.assertIn("ERR-DEP-F3-CONVENIENCE-CRATE-001", [f["code"] for f in f_req])

            # 3. Direct dependency on unadmitted exception candidate (`blake3`) -> refused.
            r_exc = Path(tmp) / "r_exc"
            shutil.copytree(base, r_exc)
            with (r_exc / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nblake3 = "=1.5.0"\n')
            f_exc: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r_exc, f_exc, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-UNADMITTED-EXCEPTION-DIRECT-001", [f["code"] for f in f_exc])

            # 4. Unpinned direct dependency on an asupersync_closure exception candidate -> refused.
            r_unpin = Path(tmp) / "r_unpin"
            shutil.copytree(base, r_unpin)
            with (r_unpin / "crates" / "fss-core" / "Cargo.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[dependencies]\nzeroize = "1.9"\n')
            f_unpin: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r_unpin, f_unpin, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-UNADMITTED-EXCEPTION-DIRECT-001", [f["code"] for f in f_unpin])

    def test_03_adversarial_serde_durable_bytes_and_policy_weakening(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_serde_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Derive Serialize inside durable-format crate fss-ledger -> refused.
            r1 = Path(tmp) / "r_serde_durable"
            shutil.copytree(base, r1)
            (r1 / "crates" / "fss-ledger" / "src" / "bad_row.rs").write_text(
                "#[derive(serde::Serialize, serde::Deserialize)]\npub struct BadLedgerRow(u64);\n",
                encoding="utf-8",
            )
            f1: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r1, f1, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-SERDE-DURABLE-DERIVE-001", [f["code"] for f in f1])

            # 2. Constitution weakening serdeDurableFormatAuthority -> refused.
            r2 = Path(tmp) / "r_const_weak"
            shutil.copytree(base, r2)
            cp = r2 / "architecture" / "dependency_constitution.json"
            cdoc = json.loads(cp.read_text(encoding="utf-8"))
            cdoc["production"]["serdeDurableFormatAuthority"] = True
            cp.write_text(json.dumps(cdoc, indent=2), encoding="utf-8")
            f2: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r2, f2, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-SERDE-DURABLE-POLICY-001", [f["code"] for f in f2])

            # 3. Allowlist weakening serde_may_not_define_durable_bytes -> refused.
            r3 = Path(tmp) / "r_allow_weak"
            shutil.copytree(base, r3)
            ap = r3 / "architecture" / "dependency_allowlist.toml"
            ap.write_text(
                ap.read_text(encoding="utf-8").replace(
                    "serde_may_not_define_durable_bytes = true",
                    "serde_may_not_define_durable_bytes = false",
                ),
                encoding="utf-8",
            )
            f3: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r3, f3, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-ALLOWLIST-SERDE-001", [f["code"] for f in f3])

    def test_04_adversarial_registry_crosswalk_row_drift_pending_erasure_and_mirror_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dep_f3_drift_") as tmp:
            base = Path(tmp) / "repo"
            build_minimal_clean_repo(base)

            # 1. Drop DEP-CLASS-F3 from DEP-FUND-001 in dependencies.json -> refused.
            r1 = Path(tmp) / "r_xwalk"
            shutil.copytree(base, r1)
            dp = r1 / "architecture" / "dependencies.json"
            doc = json.loads(dp.read_text(encoding="utf-8"))
            for row in doc["dependencies"]:
                if row["id"] == "DEP-FUND-001":
                    row["constitutionClasses"] = ["DEP-CLASS-F4"]
            dp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
            f1: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r1, f1, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-REGISTRY-CROSSWALK-001", [f["code"] for f in f1])

            # 2. Drift DEP-CLASS-F3 admission rule in dependency_constitution.json -> refused.
            r2 = Path(tmp) / "r_row"
            shutil.copytree(base, r2)
            cp = r2 / "architecture" / "dependency_constitution.json"
            cdoc = json.loads(cp.read_text(encoding="utf-8"))
            for row in cdoc["classes"]:
                if row["id"] == "DEP-CLASS-F3":
                    row["admission"] = "ambient"
            cp.write_text(json.dumps(cdoc, indent=2), encoding="utf-8")
            f2: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r2, f2, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-ROW-DRIFT-001", [f["code"] for f in f2])

            # 3. Erase pending owner decision fss-ndxis -> refused.
            r3 = Path(tmp) / "r_pend"
            shutil.copytree(base, r3)
            ap3 = r3 / "architecture" / "dependency_allowlist.toml"
            txt3 = ap3.read_text(encoding="utf-8")
            ap3.write_text(txt3.split("[pending_owner_decisions.fss-ndxis]")[0], encoding="utf-8")
            f3: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r3, f3, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-PENDING-DECISION-DROPPED-001", [f["code"] for f in f3])

            # 4. Root vs docs DEPENDENCY_CONSTITUTION.md drift -> refused.
            r4 = Path(tmp) / "r_mir"
            shutil.copytree(base, r4)
            with (r4 / "DEPENDENCY_CONSTITUTION.md").open("a", encoding="utf-8") as fh:
                fh.write("\n<!-- drifted -->\n")
            f4: list[dict[str, object]] = []
            mod.audit_fundamental_data_shape_class(r4, f4, metadata={"packages": []})
            self.assertIn("ERR-DEP-F3-MIRROR-DRIFT-001", [f["code"] for f in f4])

    def test_05_authority_stale_generation_redaction_expiry_and_bundle_tamper(self) -> None:
        r_unauth = run_cli("verify", "--authority", "   ")
        self.assertEqual(r_unauth.returncode, 1)
        d_unauth = json.loads(r_unauth.stdout)
        self.assertEqual(d_unauth["state"], "unauthorized")
        self.assertEqual(d_unauth["findings"][0]["code"], "ERR-DEP-F3-UNAUTHORIZED-001")

        r_stale = run_cli("verify", "--authority", "a", "--generation", "1", "--expected-generation", "2")
        self.assertEqual(r_stale.returncode, 1)
        d_stale = json.loads(r_stale.stdout)
        self.assertEqual(d_stale["state"], "stale_generation")
        self.assertEqual(d_stale["findings"][0]["code"], "ERR-DEP-F3-STALE-GENERATION-001")

        with tempfile.TemporaryDirectory(prefix="dep_f3_sec_") as tmp:
            bdir = Path(tmp) / "bundle"
            tok = "sk_live_DEPF3SECRET4411"
            res = run_cli(
                "verify",
                "--authority", f"Bearer {tok}",
                "--generation", "3",
                "--expected-generation", "3",
                "--bundle-dir", str(bdir),
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            for fname in mod.BUNDLE_FILES:
                self.assertNotIn(tok, (bdir / fname).read_text(encoding="utf-8"), fname)
            self.assertEqual(run_cli("verify-bundle", str(bdir)).returncode, 0)

            # Expired bundle fails closed.
            future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=10)
            exp = mod.verify_bundle(bdir, now_utc=future)
            self.assertFalse(exp["ok"])
            self.assertIn("bundle expired", exp["errors"])

            # Tampering with a member payload fails closed.
            (bdir / "remediation.json").write_text('{"tampered":true}\n', encoding="utf-8")
            vt = run_cli("verify-bundle", str(bdir))
            self.assertEqual(vt.returncode, 1)
            self.assertFalse(json.loads(vt.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
