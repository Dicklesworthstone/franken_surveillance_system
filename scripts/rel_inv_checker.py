#!/usr/bin/env python3
"""scripts/rel_inv_checker.py — Executable release-constitution invariant
conformance engine (`LOCAL_QUALIFICATION_AND_RELEASE.md`, `REL-INV-001..010`).

Each invariant checker verifies BOTH:
  1. Bidirectional normative traceability against `LOCAL_QUALIFICATION_AND_RELEASE.md`
     and `architecture/local_qualification.toml` (exact invariant identity, wording,
     and machine-readable flags — never a superficial string presence check), AND
  2. Live executable positive + adversarial fault scenarios against the real
     repository release/qualification modules (`release_publication.py`,
     `offline_release_harness.py`, `target_matrix.py`, `sibling_closure.py`,
     `qualification_receipt.py`, etc.) producing a canonical SHA-256-sealed
     conformance proof receipt (`fss.release_invariant_proof.v1`).

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import offline_release_harness  # noqa: E402
import qualification_receipt  # noqa: E402
import release_publication  # noqa: E402

SCHEMA = "fss.release_invariant_proof.v1"


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _check_doc_invariant(
    repo_root: Path,
    inv_id: str,
    title: str,
    required_phrases: tuple[str, ...],
) -> dict[str, Any]:
    doc_path = repo_root / "LOCAL_QUALIFICATION_AND_RELEASE.md"
    if not doc_path.is_file():
        return {"ok": False, "findings": [f"missing {doc_path}"], "docSha256": None}
    raw = doc_path.read_bytes()
    text = raw.decode("utf-8")
    doc_sha = sha256_bytes(raw)
    heading = f"### `{inv_id}` — {title}"
    findings: list[str] = []
    if heading not in text:
        findings.append(f"missing exact normative heading: {heading}")
    else:
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        normalized = " ".join(section.split()).lower()
        for phrase in required_phrases:
            if phrase.lower() not in normalized:
                findings.append(f"{inv_id} section missing normative contract phrase: {phrase!r}")
    return {"ok": not findings, "docSha256": doc_sha, "heading": heading, "findings": findings}


def _load_local_qual_toml(repo_root: Path) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    path = repo_root / "architecture" / "local_qualification.toml"
    if not path.is_file():
        return None, None, [f"missing {path}"]
    raw = path.read_bytes()
    try:
        return tomllib.loads(raw.decode("utf-8")), sha256_bytes(raw), []
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return None, None, [f"failed parsing local_qualification.toml: {exc}"]


class TracingReleaseStore(release_publication.DirectoryReleaseStore):
    """Subclasses DirectoryReleaseStore to record exact chronological I/O operations
    so REL-INV-008 proves root-last publication ordering mechanically."""

    def __init__(
        self,
        root_dir: Path,
        faults: release_publication.FaultSchedule | None = None,
        trace: list[tuple[str, str]] | None = None,
    ) -> None:
        super().__init__(root_dir, faults=faults)
        self.trace: list[tuple[str, str]] = trace if trace is not None else []

    def put_asset(self, rel_name: str, data: bytes) -> None:
        self.trace.append(("put_asset", rel_name))
        super().put_asset(rel_name, data)

    def get_asset(self, rel_name: str) -> bytes:
        self.trace.append(("get_asset", rel_name))
        return super().get_asset(rel_name)

    def list_assets(self) -> list[str]:
        self.trace.append(("list_assets", "*"))
        return super().list_assets()

    def put_root(self, root_bytes: bytes, signature_bytes: bytes | None = None) -> None:
        self.trace.append(("put_root", release_publication.ROOT_MANIFEST_NAME))
        super().put_root(root_bytes, signature_bytes)

    def get_root(self) -> bytes | None:
        res = super().get_root()
        self.trace.append(("get_root", "present" if res is not None else "absent"))
        return res


def check_rel_inv_008(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-008 — publication is root-last`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative source & config traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-008",
        "publication is root-last",
        (
            "draft/staged assets may exist",
            "downloaded again, and verified",
            "semantic commit point",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    if cfg is not None:
        if cfg.get("download_and_verify_after_upload") is not True:
            findings.append("local_qualification.toml: download_and_verify_after_upload must be true")
        if cfg.get("partial_target_matrix_may_publish") is not False:
            findings.append("local_qualification.toml: partial_target_matrix_may_publish must be false")

    basis = sha256_bytes(b"contract_basis:fss.rel_inv_008.v1")

    def _make_artifacts(dst: Path) -> None:
        dst.mkdir(parents=True, exist_ok=True)
        (dst / "fss-linux-x86_64.tar.xz").write_bytes(b"rel-inv-008-linux-payload-v1")
        (dst / "fss-darwin-arm64.tar.xz").write_bytes(b"rel-inv-008-darwin-payload-v1")
        (dst / "SHA256SUMS.txt").write_bytes(b"rel-inv-008-checksums-v1\n")

    def _cfg(
        sub: Path,
        *,
        release_id: str,
        builder: str = "builder:native-01",
        signer: str = "signer:hsm-01",
        lease_fence: int = 1,
        faults: release_publication.FaultSchedule | None = None,
    ) -> release_publication.PublishConfig:
        art = sub / "artifacts"
        _make_artifacts(art)
        return release_publication.PublishConfig(
            release_id=release_id,
            version="0.8.0",
            artifacts_dir=art,
            remote_store_dir=sub / "remote",
            state_dir=sub / "state",
            principal="operator:rel-inv-008",
            capability="release:publish",
            lease_fence=lease_fence,
            builder_identity=builder,
            signer_identity=signer,
            contract_basis_digest=basis,
            toolchain_id="nightly-2026-08-31",
            faults=faults or release_publication.FaultSchedule(),
        )

    # 2. Positive mechanical ordering proof via traced DirectoryReleaseStore.
    trace: list[tuple[str, str]] = []
    orig_store_cls = release_publication.DirectoryReleaseStore
    try:
        def _traced_factory(root_dir: Path, faults: release_publication.FaultSchedule | None = None) -> TracingReleaseStore:
            return TracingReleaseStore(root_dir, faults=faults, trace=trace)

        release_publication.DirectoryReleaseStore = _traced_factory  # type: ignore[assignment]
        nom_dir = work_dir / "nominal"
        nom_cfg = _cfg(nom_dir, release_id="rel:inv008:nominal")
        nom_res = release_publication.publish_release(nom_cfg)
    finally:
        release_publication.DirectoryReleaseStore = orig_store_cls

    put_root_indices = [idx for idx, (op, _) in enumerate(trace) if op == "put_root"]
    put_asset_indices = [idx for idx, (op, _) in enumerate(trace) if op == "put_asset"]
    get_asset_indices = [idx for idx, (op, _) in enumerate(trace) if op == "get_asset"]

    ordering_ok = (
        nom_res.get("state") == "published"
        and len(put_root_indices) == 1
        and len(put_asset_indices) == 3
        and len(get_asset_indices) >= 3
        and max(put_asset_indices) < put_root_indices[0]
        and min(get_asset_indices) < put_root_indices[0]
        and len([i for i in get_asset_indices if i < put_root_indices[0]]) == 3
        and max(put_asset_indices) < min(get_asset_indices)
    )
    ver_nom = release_publication.verify_published_release(nom_dir / "remote")
    ordering_ok = ordering_ok and ver_nom.get("state") == "verified"
    scenarios.append(
        {
            "scenario": "nominal_root_last_io_trace",
            "verdict": "pass" if ordering_ok else "fail",
            "state": nom_res.get("state"),
            "rootDigest": nom_res.get("rootDigest"),
            "traceLength": len(trace),
            "putRootIndex": put_root_indices[0] if put_root_indices else None,
            "traceDigest": sha256_bytes(canonical_json_bytes(trace)),
        }
    )
    if not ordering_ok:
        findings.append(f"nominal root-last I/O ordering invariant violated: trace={trace}")

    # 3. Cancellation at all 4 boundaries MUST leave remote root absent.
    for stage in ("prepare", "upload_asset", "download_verify", "publish_root"):
        c_dir = work_dir / f"cancel_{stage}"
        c_res = release_publication.publish_release(
            _cfg(
                c_dir,
                release_id=f"rel:inv008:cancel-{stage}",
                faults=release_publication.FaultSchedule(cancel_at=stage),
            )
        )
        root_absent = release_publication.DirectoryReleaseStore(c_dir / "remote").get_root() is None
        ok = c_res.get("state") == "cancelled" and root_absent
        scenarios.append(
            {
                "scenario": f"cancel_at_{stage}_root_absent",
                "verdict": "pass" if ok else "fail",
                "state": c_res.get("state"),
                "rootAbsent": root_absent,
            }
        )
        if not ok:
            findings.append(f"cancel_at={stage} failed root-last guarantee: state={c_res.get('state')} root_absent={root_absent}")

    # 4. Fault matrix: download corruption, extra remote asset, partial write -> root NEVER written.
    for name, faults, expected_err in (
        (
            "corrupt_download_blocks_root",
            release_publication.FaultSchedule(corrupt_download_asset="fss-linux-x86_64.tar.xz"),
            "download_digest_mismatch",
        ),
        (
            "extra_remote_asset_blocks_root",
            release_publication.FaultSchedule(inject_extra_remote_asset="stray-extra.bin"),
            "remote_asset_set_mismatch",
        ),
        (
            "partial_upload_io_blocks_root",
            release_publication.FaultSchedule(partial_write_asset="fss-darwin-arm64.tar.xz"),
            "partial_io",
        ),
    ):
        f_dir = work_dir / name
        f_res = release_publication.publish_release(
            _cfg(f_dir, release_id=f"rel:inv008:{name}", faults=faults)
        )
        root_absent = release_publication.DirectoryReleaseStore(f_dir / "remote").get_root() is None
        ok = f_res.get("state") == "failed" and f_res.get("errorCode") == expected_err and root_absent
        scenarios.append(
            {
                "scenario": name,
                "verdict": "pass" if ok else "fail",
                "state": f_res.get("state"),
                "errorCode": f_res.get("errorCode"),
                "rootAbsent": root_absent,
            }
        )
        if not ok:
            findings.append(f"fault scenario {name} violated root-last: res={f_res} root_absent={root_absent}")

    # 5. Adversarial root-before-assets: craft a store with root present while a referenced payload is missing.
    adv_dir = work_dir / "adversarial_root_before_assets"
    adv_cfg = _cfg(adv_dir, release_id="rel:inv008:adv")
    adv_pub = release_publication.publish_release(adv_cfg)
    (adv_dir / "remote" / "payloads" / "fss-darwin-arm64.tar.xz").unlink()
    adv_ver = release_publication.verify_published_release(adv_dir / "remote")
    adv_ok = adv_pub.get("state") == "published" and adv_ver.get("state") != "verified"
    scenarios.append(
        {
            "scenario": "adversarial_root_with_missing_asset_rejected",
            "verdict": "pass" if adv_ok else "fail",
            "verifyState": adv_ver.get("state"),
            "errorCode": adv_ver.get("errorCode"),
        }
    )
    if not adv_ok:
        findings.append(f"adversarial root-with-missing-asset was not rejected: {adv_ver}")

    # 6. Lost-ACK indeterminate quarantine & reconciliation.
    ind_dir = work_dir / "lost_ack_reconcile"
    ind_cfg = _cfg(
        ind_dir,
        release_id="rel:inv008:indet",
        faults=release_publication.FaultSchedule(lost_ack_on_root_publish=True),
    )
    ind_res = release_publication.publish_release(ind_cfg)
    rec_res = release_publication.reconcile_indeterminate(
        release_id="rel:inv008:indet",
        remote_store_dir=ind_dir / "remote",
        state_dir=ind_dir / "state",
    )
    ind_ok = ind_res.get("state") == "indeterminate" and rec_res.get("state") == "published"
    scenarios.append(
        {
            "scenario": "lost_ack_indeterminate_reconciles_to_verified_root",
            "verdict": "pass" if ind_ok else "fail",
            "initialState": ind_res.get("state"),
            "reconciledState": rec_res.get("state"),
        }
    )
    if not ind_ok:
        findings.append(f"lost-ACK reconcile scenario failed: initial={ind_res} reconciled={rec_res}")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-008",
        "invariantTitle": "publication is root-last",
        "beadId": "fss-x4a.29.16.8",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_remote_object_store_network_transport",
            "hardware_hsm_signing_device",
        ],
        "recoveryGuidance": (
            "REL-INV-008 verified across nominal trace and adversarial faults"
            if not findings
            else "repair root-last publication ordering or normative contract drift before releasing"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_008_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def evaluate_release_authority_decision(
    *,
    local_native_status: str,
    hosted_ci_status: str,
) -> dict[str, Any]:
    """Deterministic REL-INV-010 authority evaluator.

    Rules from `LOCAL_QUALIFICATION_AND_RELEASE.md` (REL-INV-010):
      - Hosted CI success NEVER overrides a local/native failure or absent/indeterminate local proof.
      - Hosted CI unavailability, throttling, or queue state is operational metadata and NEVER
        blocks a locally qualified release.
      - Hosted CI failure alongside a local pass surfaces an explicit `investigate_hosted_signal`
        decision so discrepancies are investigated rather than silently ignored.
    """
    local_norm = local_native_status.strip().lower()
    hosted_norm = hosted_ci_status.strip().lower()

    if local_norm == "failed":
        return {
            "decision": "refuse_release",
            "authority": "local_dsr_receipt",
            "errorCode": (
                "hosted_cannot_override_local_failure"
                if hosted_norm == "passed"
                else "local_qualification_failed"
            ),
            "hostedOverrodeLocal": False,
            "requiresInvestigation": True,
            "hostedOperationalStatus": hosted_norm,
        }
    if local_norm != "passed":
        return {
            "decision": "refuse_release",
            "authority": "local_dsr_receipt",
            "errorCode": "missing_local_dsr_authority",
            "hostedOverrodeLocal": False,
            "requiresInvestigation": hosted_norm == "failed",
            "hostedOperationalStatus": hosted_norm,
        }
    if hosted_norm == "failed":
        return {
            "decision": "investigate_hosted_signal",
            "authority": "local_dsr_receipt",
            "errorCode": "hosted_failure_requires_investigation",
            "hostedOverrodeLocal": False,
            "requiresInvestigation": True,
            "hostedOperationalStatus": hosted_norm,
        }
    return {
        "decision": "admit_release",
        "authority": "local_dsr_receipt",
        "errorCode": None,
        "hostedOverrodeLocal": False,
        "requiresInvestigation": False,
        "hostedOperationalStatus": hosted_norm,
    }


def check_rel_inv_010(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-010 — hosted CI is supplementary`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative source & config traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-010",
        "hosted CI is supplementary",
        (
            "hosted github failures may reveal a problem and must be investigated",
            "hosted success is not required release evidence",
            "cannot override a local/native failure",
            "operational metadata, not product correctness",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    if cfg is not None:
        if cfg.get("authority") != "local_dsr_receipt":
            findings.append(f"local_qualification.toml: authority must be 'local_dsr_receipt', got {cfg.get('authority')!r}")
        if cfg.get("github_hosted_required") is not False:
            findings.append("local_qualification.toml: github_hosted_required must be false")
        if cfg.get("workflow_yaml_role") != "portable_executable_specification_only":
            findings.append(
                f"local_qualification.toml: workflow_yaml_role must be 'portable_executable_specification_only', got {cfg.get('workflow_yaml_role')!r}"
            )

    rel_qual_path = repo_root / "architecture" / "release_qualification.json"
    rel_qual_sha = None
    if not rel_qual_path.is_file():
        findings.append(f"missing {rel_qual_path}")
    else:
        raw = rel_qual_path.read_bytes()
        rel_qual_sha = sha256_bytes(raw)
        try:
            rq = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            findings.append(f"invalid release_qualification.json: {exc}")
            rq = {}
        if rq.get("releaseAuthority") != "local_dsr":
            findings.append(f"release_qualification.json: releaseAuthority must be 'local_dsr', got {rq.get('releaseAuthority')!r}")
        if rq.get("hostedActionsRole") != "portable_supplementary_specification":
            findings.append(
                f"release_qualification.json: hostedActionsRole must be 'portable_supplementary_specification', got {rq.get('hostedActionsRole')!r}"
            )

    # 2. Core workflows & local_qualification.toml portability (via FSS-194 checker).
    wf_check = offline_release_harness.check_local_qualification_policy(repo_root)
    scenarios.append(
        {
            "scenario": "core_workflows_self_hosted_and_portable",
            "verdict": "pass" if wf_check["ok"] else "fail",
            "coreWorkflowsVerified": wf_check.get("coreWorkflowsVerified", []),
            "supplementaryDriftCount": len(wf_check.get("supplementaryWorkflowDrift", [])),
        }
    )
    if not wf_check["ok"]:
        findings.extend(wf_check.get("findings", []))

    # 3. Decision-matrix enforcement: hosted success cannot override local failure; hosted unavailable/throttled does not block local pass; hosted failure triggers investigation.
    for name, local_st, hosted_st, want_decision in (
        ("local_pass_hosted_unavailable_admits", "passed", "unavailable", "admit_release"),
        ("local_pass_hosted_throttled_admits", "passed", "throttled", "admit_release"),
        ("local_pass_hosted_queued_admits", "passed", "queued", "admit_release"),
        ("local_fail_hosted_green_refuses", "failed", "passed", "refuse_release"),
        ("local_missing_hosted_green_refuses", "missing", "passed", "refuse_release"),
        ("local_pass_hosted_fail_investigates", "passed", "failed", "investigate_hosted_signal"),
    ):
        dec = evaluate_release_authority_decision(local_native_status=local_st, hosted_ci_status=hosted_st)
        ok = dec["decision"] == want_decision and dec["authority"] == "local_dsr_receipt" and not dec["hostedOverrodeLocal"]
        scenarios.append(
            {
                "scenario": name,
                "verdict": "pass" if ok else "fail",
                "decision": dec["decision"],
                "errorCode": dec["errorCode"],
            }
        )
        if not ok:
            findings.append(f"decision matrix scenario '{name}' failed: got {dec}")

    # 4. Live end-to-end offline release rehearsal proving full release succeeds with GitHub-hosted runners unavailable (only when repo has full sibling inputs).
    if wf_check["ok"] and (repo_root / "architecture" / "franken_imports.json").is_file():
        rehearsal_work = work_dir / "offline-rehearsal"
        req = offline_release_harness.OfflineRehearsalRequest(
            repo_root=repo_root,
            work_dir=rehearsal_work,
            release_id="rel:inv010:offline",
            version="0.10.0",
            targets=["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"],
            principal="operator:rel-inv-010",
            builder="builder:local-dsr-01",
            signer="signer:airgapped-hsm-01",
            contract_basis_digest=sha256_bytes(b"contract_basis:fss.rel_inv_010.v1"),
            simulate_capacity_state="sufficient",
        )
        reh = offline_release_harness.OfflineReleaseRehearsalRunner(req).run()
        reh_ok = (
            reh.ok
            and reh.state == "published_verified"
            and reh.receipt["githubHostedStatus"] == "unavailable_by_construction"
            and reh.receipt["details"]["ghUnavailableProbe"]["exitCode"] == 127
        )
        scenarios.append(
            {
                "scenario": "live_offline_release_succeeds_without_hosted_runners",
                "verdict": "pass" if reh_ok else "fail",
                "state": reh.state,
                "receiptDigest": reh.receipt.get("receiptDigest"),
            }
        )
        if not reh_ok:
            findings.append(f"live offline release rehearsal failed: state={reh.state} error={reh.receipt.get('errorCode')}")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-010",
        "invariantTitle": "hosted CI is supplementary",
        "beadId": "fss-x4a.29.16.10",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "releaseQualificationJsonSha256": rel_qual_sha,
        "supplementaryWorkflowDrift": wf_check.get("supplementaryWorkflowDrift", []),
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_github_actions_runner_execution",
            "remote_darwin_windows_hardware_execution",
        ],
        "recoveryGuidance": (
            "REL-INV-010 verified: local DSR authority dominates and hosted CI remains strictly supplementary"
            if not findings
            else "restore local_dsr_receipt authority and self-hosted portable workflow contract"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_010_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS release constitution invariant conformance checker")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p8 = sub.add_parser("check-rel-inv-008")
    p8.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p8.add_argument("--work-dir", type=Path, default=None)

    p10 = sub.add_parser("check-rel-inv-010")
    p10.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p10.add_argument("--work-dir", type=Path, default=None)

    args = parser.parse_args(argv)
    if args.cmd == "check-rel-inv-008":
        if args.work_dir is not None:
            res = check_rel_inv_008(args.repo_root, args.work_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="rel-inv-008-") as td:
                res = check_rel_inv_008(args.repo_root, Path(td))
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.cmd == "check-rel-inv-010":
        if args.work_dir is not None:
            res = check_rel_inv_010(args.repo_root, args.work_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="rel-inv-010-") as td:
                res = check_rel_inv_010(args.repo_root, Path(td))
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
