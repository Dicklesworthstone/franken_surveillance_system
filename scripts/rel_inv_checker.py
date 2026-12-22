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
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import claim_proof_bundle_checker  # noqa: E402
import evidence_label_validator  # noqa: E402
import imp_dsr_matrix_001_gate  # noqa: E402
from json_instance_validate import JsonInstanceValidationError, parse_strict_json  # noqa: E402
import offline_release_harness  # noqa: E402
import public_claim_evaluator  # noqa: E402
import qualification_receipt  # noqa: E402
import release_artifacts  # noqa: E402
import release_publication  # noqa: E402
import sibling_closure  # noqa: E402
import toolchain_probe  # noqa: E402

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


def check_rel_inv_005(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Exercise native identity enforcement. This proof cannot qualify any host."""
    work_dir.mkdir(parents=True, exist_ok=True)
    title = "native behavior is tested natively"
    doc = _check_doc_invariant(repo_root, "REL-INV-005", title, (
        "macOS/Apple Silicon, Linux ISA profiles, Windows, device adapters, accelerators, "
        "filesystems, and network/media boundaries are qualified on the actual required hosts or hardware.",
        "Cross-compilation can establish buildability, not native behavioral readiness.",
    ))
    cfg, toml_sha, errors = _load_local_qual_toml(repo_root)
    findings = list(doc["findings"]) + errors
    # Independent expected tuples for the three registered platform lanes.
    targets = {
        "x86_64-unknown-linux-gnu": ("QL-LINUX-001", "linux-x86_64", "linux/amd64"),
        "aarch64-apple-darwin": ("QL-MACOS-001", "darwin-arm64", "darwin/arm64"),
        "x86_64-pc-windows-msvc": ("QL-WINDOWS-001", "windows-x86_64", "windows/amd64"),
    }
    toolchain = (cfg or {}).get("toolchain")
    if not isinstance(toolchain, dict) or toolchain.get("host_triples") != {
        target: scope for target, (_, scope, _) in targets.items()
    }:
        findings.append("registered native host triples or platform scopes differ")
    registry_sha = None
    try:
        raw = (repo_root / "architecture/release_qualification.json").read_bytes()
        registry_sha = sha256_bytes(raw)
        rows = parse_strict_json(raw.decode("utf-8"))["lanes"]
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("invalid lane list")
        native = [row for row in rows if row.get("kind") == "native_release"]
        if len(native) != len(targets):
            findings.append("native release lane count differs")
        for lane, scope, dsr_target in targets.values():
            matches = [row for row in rows if row.get("id") == lane]
            if (len(matches) != 1 or matches[0] not in native or matches[0].get("authority") != "local"
                    or matches[0].get("scope") != scope
                    or matches[0].get("command") != f"dsr build --target {dsr_target}"):
                findings.append(f"{lane} missing, duplicated or inconsistent with native execution")
    except (OSError, ValueError, TypeError, KeyError, RecursionError, JsonInstanceValidationError):
        findings.append("invalid native release lane registry")

    scenarios = []
    # Evaluate the DSR decision and the real stage verifier independently for
    # every pair. Use disposable local inputs, with no build or publication.
    with tempfile.TemporaryDirectory(dir=work_dir) as td:
        root = Path(td)
        for target, (lane, _, _) in targets.items():
            for host in (*targets, ""):
                expected = host == target
                admission = imp_dsr_matrix_001_gate.enforce_native_host_match(
                    host_target=host, requested_target=target,
                )
                case = root / str(len(scenarios))
                ctx = release_artifacts.Context("0.0.1", target, case / "stage", case / "artifacts",
                                                case / "receipts", 0)
                ctx.stage.mkdir(parents=True)
                ctx.receipts.mkdir()
                qualification_receipt.atomic_write_bytes(ctx.stage / "fixture.txt", b"conformance only\n")
                build = {
                    "schema": "fss.release_build_receipt.v1", "version": ctx.version,
                    "target": target, "hostTarget": host, "sourceDateEpoch": 0,
                    "sourceCommit": "1" * 40, "toolchain": "nightly-2026-12-07",
                    "cargoLockSha256": "1" * 64, "repositoryManifestSha256": "2" * 64,
                    "cargoMetadataSha256": "3" * 64, "smokeHelpSha256": "4" * 64,
                    "capabilitiesSha256": "5" * 64, "claimBoundary": "design_skeleton",
                }
                qualification_receipt.atomic_write_bytes(ctx.receipts / "build.json", canonical_json_bytes(build))
                try:
                    release_artifacts.verify_stage(ctx)
                    verified = True
                except release_artifacts.NativeReceiptError:
                    verified = False
                outputs = {p.name for p in ctx.receipts.iterdir()} - {"build.json"}
                passed = (admission["admitted"] is expected and verified is expected
                          and outputs == ({"verification.json", "STAGE_SHA256SUMS.txt"} if expected else set()))
                scenarios.append({
                    "scenario": f"{lane}:{host or 'missing'}", "verdict": "pass" if passed else "fail",
                    "target": target, "host": host, "expectedAdmission": expected, "stageVerified": verified,
                    "dsrDecision": admission["reason"], "buildDigest": sha256_bytes(canonical_json_bytes(build)),
                })
                if not passed:
                    findings.append(f"{lane} failed host/target enforcement for {host or 'missing host'}")
    receipt = {
        "schema": SCHEMA, "invariantId": "REL-INV-005", "invariantTitle": title,
        "beadId": "fss-x4a.29.16.5", "ok": not findings, "verdict": "failed" if findings else "passed",
        "normativeSource": doc, "localQualificationTomlSha256": toml_sha,
        "releaseQualificationJsonSha256": registry_sha, "scenarios": scenarios,
        "scenarioCount": len(scenarios), "scenariosPassed": sum(s["verdict"] == "pass" for s in scenarios),
        "findings": findings, "excludedDimensions": ["live_native_execution", "physical_hardware", "publication"],
        "recoveryGuidance": "Check the platform registry and repeat native qualification on the exact controlled host.",
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    path = work_dir / "rel_inv_005_proof.json"
    qualification_receipt.write_json_atomic(path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(path)
    return receipt


def check_rel_inv_006(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-006 — partial matrices are never blessed`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-006",
        "partial matrices are never blessed",
        (
            "interrupted/resumed dsr run",
            "withheld until every required lane",
            "explicit staged evidence",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    if cfg is not None and cfg.get("partial_target_matrix_may_publish") is not False:
        findings.append("local_qualification.toml: partial_target_matrix_may_publish must be false")

    tm_script = str(SCRIPTS_DIR / "target_matrix.py")
    state_path = work_dir / "matrix_state.json"

    def _run_tm(*args: str) -> tuple[int, dict[str, Any]]:
        proc = subprocess.run(
            [sys.executable, tm_script, *args],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return proc.returncode, json.loads(proc.stdout)

    targets = ["aarch64-apple-darwin", "x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"]
    rc, init_out = _run_tm("init", "--state", str(state_path), "--targets", *targets)
    rc0, c0 = _run_tm("complete", "--state", str(state_path))
    s_empty_ok = rc == 0 and rc0 == 0 and c0.get("complete") is False and len(c0.get("missing", [])) == 3
    scenarios.append({"scenario": "empty_matrix_is_incomplete", "verdict": "pass" if s_empty_ok else "fail", "missingCount": len(c0.get("missing", []))})
    if not s_empty_ok:
        findings.append(f"empty matrix check failed: init={init_out} complete={c0}")

    # 2. Record 2 of 3 targets -> MUST remain incomplete, resume returns exact 3rd target.
    d_linux = sha256_bytes(b"linux-asset-v1")
    d_mac = sha256_bytes(b"mac-asset-v1")
    d_win = sha256_bytes(b"win-asset-v1")
    rc_l, _ = _run_tm("record", "--state", str(state_path), "--target", "x86_64-unknown-linux-gnu", "--digest", d_linux)
    rc_m, _ = _run_tm("record", "--state", str(state_path), "--target", "aarch64-apple-darwin", "--digest", d_mac)
    rc_c2, c2 = _run_tm("complete", "--state", str(state_path))
    rc_r2, r2 = _run_tm("resume", "--state", str(state_path))
    s_partial_ok = (
        rc_l == 0
        and rc_m == 0
        and rc_c2 == 0
        and rc_r2 == 0
        and c2.get("complete") is False
        and c2.get("missing") == ["x86_64-pc-windows-msvc"]
        and r2.get("pending") == ["x86_64-pc-windows-msvc"]
    )
    scenarios.append({"scenario": "two_of_three_targets_never_blessed_and_resumes_exact_missing", "verdict": "pass" if s_partial_ok else "fail", "pending": r2.get("pending")})
    if not s_partial_ok:
        findings.append(f"partial matrix check failed: complete={c2} resume={r2}")

    # 3. Idempotent duplicate record passes; conflicting digest on done target refuses (exit 1).
    rc_dup, _ = _run_tm("record", "--state", str(state_path), "--target", "x86_64-unknown-linux-gnu", "--digest", d_linux)
    rc_conf, conf = _run_tm("record", "--state", str(state_path), "--target", "x86_64-unknown-linux-gnu", "--digest", sha256_bytes(b"tampered"))
    s_idem_ok = rc_dup == 0 and rc_conf == 1 and conf.get("state") == "digest-conflict"
    scenarios.append({"scenario": "idempotent_record_and_digest_conflict_refusal", "verdict": "pass" if s_idem_ok else "fail", "conflictState": conf.get("state")})
    if not s_idem_ok:
        findings.append(f"idempotent/conflict matrix check failed: rc_dup={rc_dup} rc_conf={rc_conf} conf={conf}")

    # 4. Undeclared target refuses (exit 1).
    rc_und, und = _run_tm("record", "--state", str(state_path), "--target", "riscv64-unknown-none", "--digest", d_win)
    s_und_ok = rc_und == 1 and und.get("state") == "undeclared-target"
    scenarios.append({"scenario": "undeclared_target_refused", "verdict": "pass" if s_und_ok else "fail", "state": und.get("state")})
    if not s_und_ok:
        findings.append(f"undeclared target check failed: rc={rc_und} out={und}")

    # 5. Completing final target transitions cleanly to complete == True.
    rc_w, _ = _run_tm("record", "--state", str(state_path), "--target", "x86_64-pc-windows-msvc", "--digest", d_win)
    rc_c3, c3 = _run_tm("complete", "--state", str(state_path))
    s_full_ok = rc_w == 0 and rc_c3 == 0 and c3.get("complete") is True and c3.get("missing") == []
    scenarios.append({"scenario": "resumed_full_matrix_blesses_only_at_100pct", "verdict": "pass" if s_full_ok else "fail", "state": c3.get("state")})
    if not s_full_ok:
        findings.append(f"full matrix completion failed: rc_w={rc_w} c3={c3}")

    # 6. Corrupt / truncated matrix state fails closed (exit 2), never treated as complete.
    corrupt_path = work_dir / "corrupt_matrix.json"
    corrupt_path.write_text("{not-valid-json", encoding="utf-8")
    rc_bad, bad_out = _run_tm("complete", "--state", str(corrupt_path))
    s_corrupt_ok = rc_bad == 2 and bad_out.get("state") == "corrupt"
    scenarios.append({"scenario": "corrupt_matrix_state_fails_closed", "verdict": "pass" if s_corrupt_ok else "fail", "state": bad_out.get("state")})
    if not s_corrupt_ok:
        findings.append(f"corrupt state check failed: rc={rc_bad} out={bad_out}")

    # 7. End-to-end offline release rehearsal refuses partial matrix and leaves root unpublished.
    if (repo_root / "architecture" / "franken_imports.json").is_file() and (repo_root / ".github" / "workflows" / "release.yml").is_file():
        part_work = work_dir / "partial-release"
        part_req = offline_release_harness.OfflineRehearsalRequest(
            repo_root=repo_root,
            work_dir=part_work,
            release_id="rel:inv006:partial",
            version="0.6.0",
            targets=targets,
            principal="operator:rel-inv-006",
            builder="builder:local-dsr-01",
            signer="signer:airgapped-hsm-01",
            contract_basis_digest=sha256_bytes(b"contract_basis:fss.rel_inv_006.v1"),
            simulate_capacity_state="sufficient",
            simulate_matrix_resume=False,
        )
        part_res = offline_release_harness.OfflineReleaseRehearsalRunner(part_req).run()
        root_absent = not (part_work / "remote-release-store" / "root" / release_publication.ROOT_MANIFEST_NAME).exists()
        s_e2e_ok = (not part_res.ok) and part_res.state == "blocked_partial_matrix" and root_absent
        scenarios.append({"scenario": "e2e_partial_matrix_blocks_release_root", "verdict": "pass" if s_e2e_ok else "fail", "state": part_res.state, "rootAbsent": root_absent})
        if not s_e2e_ok:
            findings.append(f"e2e partial matrix did not block publication: state={part_res.state} root_absent={root_absent}")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-006",
        "invariantTitle": "partial matrices are never blessed",
        "beadId": "fss-x4a.29.16.6",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_multi_host_darwin_windows_native_execution",
        ],
        "recoveryGuidance": (
            "REL-INV-006 verified: interrupted matrices retain staged progress without blessing partial sets"
            if not findings
            else "restore partial_target_matrix_may_publish=false and target-matrix gating"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_006_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def check_rel_inv_003(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-003 — exact sibling closure`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative source & local_qualification.toml traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-003",
        "exact sibling closure",
        (
            "every asupersync/franken path dependency",
            "exact clean revision",
            "locked/offline",
            "main commit alone is not sufficient identity",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    if cfg is not None:
        if cfg.get("exact_sibling_revision_closure") is not True:
            findings.append("local_qualification.toml: exact_sibling_revision_closure must be true")
        if cfg.get("locked_resolution") is not True:
            findings.append("local_qualification.toml: locked_resolution must be true")
        if cfg.get("offline_after_provisioning") is not True:
            findings.append("local_qualification.toml: offline_after_provisioning must be true")

    # 2. Verify repository qualification scripts enforce sealed locked/offline sibling closure.
    qualify_sh = repo_root / "scripts" / "qualify.sh"
    rel_qualify_sh = repo_root / "scripts" / "release_qualify.sh"
    scripts_ok = True
    for script_path, required_tokens in (
        (
            qualify_sh,
            ("CARGO_NET_OFFLINE=true", "RUSTUP_AUTO_INSTALL=0", "sibling_closure.py", "--locked --offline", "--sibling-digest"),
        ),
        (
            rel_qualify_sh,
            ("CARGO_NET_OFFLINE=true", "RUSTUP_AUTO_INSTALL=0", "--locked --offline"),
        ),
    ):
        if not script_path.is_file():
            scripts_ok = False
            findings.append(f"missing qualification script: {script_path}")
        else:
            body = script_path.read_text(encoding="utf-8")
            for tok in required_tokens:
                if tok not in body:
                    scripts_ok = False
                    findings.append(f"{script_path.name} missing required offline/closure token: {tok!r}")
    scenarios.append(
        {
            "scenario": "scripts_enforce_locked_offline_and_sibling_digest",
            "verdict": "pass" if scripts_ok else "fail",
        }
    )

    # 3. Verify live repo sibling inputs, franken_imports registry, Cargo.lock, and deterministic digest.
    missing_live = [rel for rel in sibling_closure.SIBLING_INPUTS if not (repo_root / rel).is_file()]
    cargo_lock_ok = (repo_root / "Cargo.lock").is_file()
    live_digest_1: str | None = None
    live_digest_2: str | None = None
    cli_digest: str | None = None
    imports_count = 0
    if missing_live:
        findings.append(f"missing pinned sibling closure inputs in repo_root: {missing_live}")
    if not cargo_lock_ok:
        findings.append("missing Cargo.lock for locked/offline resolution")
    if not missing_live:
        live_digest_1 = sibling_closure.compute_sibling_digest(repo_root)
        live_digest_2 = sibling_closure.compute_sibling_digest(repo_root)
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "sibling_closure.py"), str(repo_root)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode == 0:
            cli_digest = proc.stdout.strip()
        else:
            findings.append(f"sibling_closure.py CLI failed on repo_root: rc={proc.returncode} err={proc.stderr.strip()}")
        try:
            fi_doc = json.loads((repo_root / "architecture" / "franken_imports.json").read_text(encoding="utf-8"))
            imports = fi_doc.get("imports", [])
            imports_count = len(imports) if isinstance(imports, list) else 0
            projects = {row.get("project") for row in imports if isinstance(row, dict)}
            if "asupersync" not in projects:
                findings.append("architecture/franken_imports.json missing asupersync sibling record")
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(f"architecture/franken_imports.json unreadable/invalid: {exc}")

    det_ok = (
        not missing_live
        and cargo_lock_ok
        and live_digest_1 is not None
        and live_digest_1.startswith("sha256:")
        and len(live_digest_1) == 71
        and live_digest_1 == live_digest_2
        and live_digest_1 == cli_digest
        and imports_count > 0
    )
    scenarios.append(
        {
            "scenario": "live_sibling_closure_deterministic_and_cli_parity",
            "verdict": "pass" if det_ok else "fail",
            "digest": live_digest_1,
            "importsCount": imports_count,
        }
    )
    if not det_ok and not missing_live and cargo_lock_ok:
        findings.append(
            f"sibling closure determinism/CLI mismatch: d1={live_digest_1} d2={live_digest_2} cli={cli_digest}"
        )

    # 4. Adversarial 1-byte drift on EACH pinned input changes the digest.
    synth_root = work_dir / "synth-closure"
    for rel in sibling_closure.SIBLING_INPUTS:
        dst = synth_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        src = repo_root / rel
        if src.is_file():
            dst.write_bytes(src.read_bytes())
        else:
            dst.write_bytes(f"synthetic-placeholder:{rel}\n".encode("utf-8"))
    base_digest = sibling_closure.compute_sibling_digest(synth_root)
    drift_digests: dict[str, str] = {}
    all_drifts_detected = True
    for rel in sibling_closure.SIBLING_INPUTS:
        target = synth_root / rel
        orig = target.read_bytes()
        try:
            target.write_bytes(orig + b"\n# sibling-drift-sentinel\n")
            mutated = sibling_closure.compute_sibling_digest(synth_root)
            drift_digests[rel] = mutated
            if mutated == base_digest:
                all_drifts_detected = False
                findings.append(f"mutating {rel} did not alter siblingClosureDigest")
        finally:
            target.write_bytes(orig)
    distinct_mutated = len(set(drift_digests.values())) == len(sibling_closure.SIBLING_INPUTS)
    if not distinct_mutated:
        all_drifts_detected = False
        findings.append("distinct sibling input mutations collided to identical digest")
    scenarios.append(
        {
            "scenario": "single_input_drift_changes_closure_digest",
            "verdict": "pass" if all_drifts_detected else "fail",
            "inputsTested": len(sibling_closure.SIBLING_INPUTS),
            "baseDigest": base_digest,
        }
    )

    # 5. Missing any pinned input fails closed (exit 1, zero stdout, no partial digest).
    fail_closed_ok = True
    for rel in sibling_closure.SIBLING_INPUTS:
        partial_root = work_dir / ("missing-" + rel.replace("/", "_").replace(".", "_"))
        for other in sibling_closure.SIBLING_INPUTS:
            if other == rel:
                continue
            dst = partial_root / other
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes((synth_root / other).read_bytes())
        proc_miss = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "sibling_closure.py"), str(partial_root)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc_miss.returncode != 1 or proc_miss.stdout.strip() != "":
            fail_closed_ok = False
            findings.append(
                f"missing {rel} did not fail closed: rc={proc_miss.returncode} stdout={proc_miss.stdout!r}"
            )
    scenarios.append(
        {
            "scenario": "missing_sibling_input_fails_closed_without_partial_digest",
            "verdict": "pass" if fail_closed_ok else "fail",
            "inputsTested": len(sibling_closure.SIBLING_INPUTS),
        }
    )

    # 6. Receipt binding: identical sourceCommit + sourceTree with distinct siblingClosureDigest
    #    yields distinct authoritative qualification receipts (main commit alone != identity).
    receipt_dir_a = work_dir / "receipt-a"
    receipt_dir_b = work_dir / "receipt-b"
    receipt_dir_a.mkdir(parents=True, exist_ok=True)
    receipt_dir_b.mkdir(parents=True, exist_ok=True)
    rec_file = work_dir / "commands.jsonl"
    rec_file.write_text(
        json.dumps(
            {
                "id": "policy",
                "status": "passed",
                "outputDigest": sha256_bytes(b"rel-inv-003-step-ok"),
                "argv": ["python3", "scripts/check-policy.py"],
            },
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )
    synth_lock = work_dir / "Cargo.lock"
    synth_lock.write_bytes(b"# synthetic lock for rel-inv-003\n")
    drifted_digest = next(iter(drift_digests.values()))
    out_a = receipt_dir_a / "qualification-receipt.json"
    out_b = receipt_dir_b / "qualification-receipt.json"
    receipt_ok = True
    for out_path, sib_dig in ((out_a, base_digest), (out_b, drifted_digest)):
        proc_r = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "qualification_receipt.py"),
                "finalize",
                "--output",
                str(out_path),
                "--records",
                str(rec_file),
                "--lane",
                "policy",
                "--source-commit",
                "git:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--source-tree",
                "git-tree:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "--sibling-digest",
                sib_dig,
                "--host-digest",
                sha256_bytes(b"host:rel-inv-003"),
                "--toolchain",
                "nightly-2026-08-31",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--started-ns",
                "1000",
                "--finished-ns",
                "2000",
                "--status",
                "passed",
                "--manifest-root",
                sha256_bytes(b"manifest:rel-inv-003"),
                "--cargo-lock",
                str(synth_lock),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc_r.returncode != 0 or not out_path.is_file():
            receipt_ok = False
            findings.append(f"qualification_receipt finalize failed: rc={proc_r.returncode} err={proc_r.stderr.strip()}")
    if receipt_ok:
        doc_a = json.loads(out_a.read_text(encoding="utf-8"))
        doc_b = json.loads(out_b.read_text(encoding="utf-8"))
        if (
            doc_a.get("sourceCommit") != doc_b.get("sourceCommit")
            or doc_a.get("siblingClosureDigest") != base_digest
            or doc_b.get("siblingClosureDigest") != drifted_digest
            or doc_a.get("siblingClosureDigest") == doc_b.get("siblingClosureDigest")
            or out_a.read_bytes() == out_b.read_bytes()
        ):
            receipt_ok = False
            findings.append("qualification receipts failed to distinguish identical commits with different sibling closures")
    scenarios.append(
        {
            "scenario": "receipt_distinguishes_same_commit_with_drifted_sibling_closure",
            "verdict": "pass" if receipt_ok else "fail",
        }
    )

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-003",
        "invariantTitle": "exact sibling closure",
        "beadId": "fss-x4a.29.16.3",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "liveSiblingClosureDigest": live_digest_1,
        "pinnedInputs": list(sibling_closure.SIBLING_INPUTS),
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_external_sibling_git_checkout_closure",
        ],
        "recoveryGuidance": (
            "REL-INV-003 verified: exact sibling closure is deterministic, fail-closed on missing inputs, and bound into receipts"
            if not findings
            else "restore exact_sibling_revision_closure/locked_resolution/offline_after_provisioning and pinned sibling inputs"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_003_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def parse_rustc_vv(text: str) -> dict[str, str]:
    """Parses `rustc -Vv` key/value lines into a normalized dictionary."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def verify_rustc_identity(
    vv_text: str,
    *,
    expected_release: str,
    expected_commit_hash: str,
    expected_commit_date: str,
    accepted_host_triples: dict[str, str],
) -> tuple[bool, dict[str, str], list[str]]:
    """Verifies exact rustc -Vv identity against pinned local_qualification.toml values."""
    parsed = parse_rustc_vv(vv_text)
    errs: list[str] = []
    if parsed.get("release") != expected_release:
        errs.append(f"rustc release mismatch: expected {expected_release!r}, got {parsed.get('release')!r}")
    if parsed.get("commit-hash") != expected_commit_hash:
        errs.append(
            f"rustc commit-hash mismatch: expected {expected_commit_hash!r}, got {parsed.get('commit-hash')!r}"
        )
    if parsed.get("commit-date") != expected_commit_date:
        errs.append(
            f"rustc commit-date mismatch: expected {expected_commit_date!r}, got {parsed.get('commit-date')!r}"
        )
    host = parsed.get("host", "")
    if host not in accepted_host_triples:
        errs.append(f"rustc host {host!r} not in accepted [toolchain.host_triples]")
    return (not errs), parsed, errs


def check_rel_inv_004(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-004 — latest qualified nightly`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative doc & config traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-004",
        "latest qualified nightly",
        (
            "pins a dated nightly",
            "rustc -vv",
            "new qualification generation",
            "moving channel at release time",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)

    tc_cfg: dict[str, Any] = cfg.get("toolchain", {}) if isinstance(cfg, dict) else {}
    pin_channel_toml = tc_cfg.get("channel")
    exp_release = tc_cfg.get("rustc_release")
    exp_commit = tc_cfg.get("rustc_commit_hash")
    exp_date = tc_cfg.get("rustc_commit_date")
    exp_components = tc_cfg.get("components")
    host_triples = tc_cfg.get("host_triples")

    pin_file_path = repo_root / "rust-toolchain.toml"
    pin_ok = True
    pin_channel_file: str | None = None
    pin_components_file: list[str] | None = None
    if not pin_file_path.is_file():
        pin_ok = False
        findings.append(f"missing {pin_file_path}")
    else:
        try:
            rt_doc = tomllib.loads(pin_file_path.read_text(encoding="utf-8"))
            rt_tc = rt_doc.get("toolchain", {})
            pin_channel_file = rt_tc.get("channel")
            pin_components_file = rt_tc.get("components")
        except (OSError, tomllib.TOMLDecodeError) as exc:
            pin_ok = False
            findings.append(f"failed parsing rust-toolchain.toml: {exc}")

    if not isinstance(pin_channel_file, str) or toolchain_probe._nightly_key(pin_channel_file) is None:
        pin_ok = False
        findings.append(f"rust-toolchain.toml channel must be a dated nightly (nightly-YYYY-MM-DD), got {pin_channel_file!r}")
    if pin_channel_file != pin_channel_toml:
        pin_ok = False
        findings.append(
            f"toolchain channel drift: rust-toolchain.toml={pin_channel_file!r} vs local_qualification.toml={pin_channel_toml!r}"
        )
    if not isinstance(exp_components, list) or pin_components_file != exp_components:
        pin_ok = False
        findings.append(
            f"toolchain components drift: rust-toolchain.toml={pin_components_file!r} vs local_qualification.toml={exp_components!r}"
        )
    if not isinstance(exp_release, str) or not isinstance(exp_commit, str) or len(exp_commit) != 40 or not isinstance(exp_date, str):
        pin_ok = False
        findings.append("local_qualification.toml [toolchain] missing exact rustc_release/rustc_commit_hash/rustc_commit_date")
    if not isinstance(host_triples, dict) or not host_triples:
        pin_ok = False
        findings.append("local_qualification.toml missing [toolchain.host_triples]")
    scenarios.append(
        {
            "scenario": "single_sourced_dated_nightly_pin_agreement",
            "verdict": "pass" if pin_ok else "fail",
            "channel": pin_channel_file,
        }
    )

    # 2. Verify live host `rustup run <pin> rustc -Vv` + required installed components.
    live_rustc_ok = False
    live_vv_parsed: dict[str, str] = {}
    installed_components: list[str] = []
    if pin_ok and isinstance(pin_channel_file, str) and isinstance(exp_release, str) and isinstance(exp_commit, str) and isinstance(exp_date, str) and isinstance(host_triples, dict):
        proc_vv = subprocess.run(
            ["rustup", "run", pin_channel_file, "rustc", "-Vv"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc_vv.returncode != 0:
            findings.append(f"rustup run {pin_channel_file} rustc -Vv failed: rc={proc_vv.returncode} err={proc_vv.stderr.strip()}")
        else:
            vv_ok, live_vv_parsed, vv_errs = verify_rustc_identity(
                proc_vv.stdout,
                expected_release=exp_release,
                expected_commit_hash=exp_commit,
                expected_commit_date=exp_date,
                accepted_host_triples=host_triples,
            )
            findings.extend(vv_errs)
            proc_comp = subprocess.run(
                ["rustup", "component", "list", "--toolchain", pin_channel_file, "--installed"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc_comp.returncode != 0:
                findings.append(f"rustup component list failed: rc={proc_comp.returncode} err={proc_comp.stderr.strip()}")
            else:
                installed_components = [ln.strip() for ln in proc_comp.stdout.splitlines() if ln.strip()]
                missing_comps = [
                    comp for comp in (exp_components or [])
                    if not any(inst == comp or inst.startswith(f"{comp}-") for inst in installed_components)
                ]
                if missing_comps:
                    findings.append(f"pinned toolchain {pin_channel_file} missing installed components: {missing_comps}")
                live_rustc_ok = vv_ok and not missing_comps
    scenarios.append(
        {
            "scenario": "live_host_rustc_vv_and_components_match_exact_pin",
            "verdict": "pass" if live_rustc_ok else "fail",
            "host": live_vv_parsed.get("host"),
            "commitHash": live_vv_parsed.get("commit-hash"),
        }
    )

    # 3. Adversarial rustc -Vv drift (wrong commit-hash / release / unaccepted host) fails closed.
    tampered_vv = (
        "rustc 1.100.0-nightly (000000000 2026-08-30)\n"
        "binary: rustc\n"
        "commit-hash: 0000000000000000000000000000000000000000\n"
        "commit-date: 2026-08-30\n"
        "host: riscv64gc-unknown-none-elf\n"
        "release: 1.99.0-nightly\n"
    )
    adv_ok_vv, _, adv_errs = verify_rustc_identity(
        tampered_vv,
        expected_release=str(exp_release or "1.100.0-nightly"),
        expected_commit_hash=str(exp_commit or "90850177249efe0321573c569aec5d12b257f8d6"),
        expected_commit_date=str(exp_date or "2026-08-30"),
        accepted_host_triples=host_triples if isinstance(host_triples, dict) else {"x86_64-unknown-linux-gnu": "linux-x86_64"},
    )
    s_adv_vv = (not adv_ok_vv) and len(adv_errs) >= 3
    scenarios.append(
        {
            "scenario": "adversarial_rustc_vv_mismatch_rejected",
            "verdict": "pass" if s_adv_vv else "fail",
            "rejectedReasons": len(adv_errs),
        }
    )
    if not s_adv_vv:
        findings.append("adversarial rustc -Vv mismatch was not rejected cleanly")

    # 4. Moving channel ("nightly") is rejected by dated-pin validator.
    moving_rejected = (
        toolchain_probe._nightly_key("nightly") is None
        and toolchain_probe._nightly_key("stable") is None
        and toolchain_probe._nightly_key("nightly-2026-08-31") == (2026, 8, 31)
    )
    scenarios.append(
        {
            "scenario": "moving_nightly_channel_rejected",
            "verdict": "pass" if moving_rejected else "fail",
        }
    )
    if not moving_rejected:
        findings.append("dated nightly parser failed to reject moving channels")

    # 5. Candidate-nightly probe reports candidacy accurately and NEVER mutates rust-toolchain.toml.
    live_probe = toolchain_probe.probe(repo_root) if pin_file_path.is_file() else {"state": "error"}
    old_pin_root = work_dir / "old-pin-repo"
    old_pin_root.mkdir(parents=True, exist_ok=True)
    old_pin_bytes = b'[toolchain]\nchannel = "nightly-2025-01-01"\nprofile = "minimal"\n'
    (old_pin_root / "rust-toolchain.toml").write_bytes(old_pin_bytes)
    cand_probe = toolchain_probe.probe(old_pin_root)
    unmodified = (old_pin_root / "rust-toolchain.toml").read_bytes() == old_pin_bytes
    s_probe_ok = (
        live_probe.get("state") in ("current", "candidate-available")
        and cand_probe.get("state") == "candidate-available"
        and isinstance(cand_probe.get("candidate"), str)
        and "NOT promoted" in str(cand_probe.get("evidence", ""))
        and unmodified
    )
    scenarios.append(
        {
            "scenario": "candidate_nightly_probe_never_auto_promotes",
            "verdict": "pass" if s_probe_ok else "fail",
            "liveProbeState": live_probe.get("state"),
            "syntheticCandidate": cand_probe.get("candidate"),
        }
    )
    if not s_probe_ok:
        findings.append(f"toolchain_probe contract check failed: live={live_probe} cand={cand_probe} unmodified={unmodified}")

    # 6. Updating the dated nightly pin creates a distinct qualification generation (new siblingClosureDigest).
    gen_root = work_dir / "pin-generation"
    for rel in sibling_closure.SIBLING_INPUTS:
        dst = gen_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        src = repo_root / rel
        dst.write_bytes(src.read_bytes() if src.is_file() else f"synthetic:{rel}\n".encode("utf-8"))
    gen_a = sibling_closure.compute_sibling_digest(gen_root)
    (gen_root / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "nightly-2026-09-01"\nprofile = "minimal"\ncomponents = ["rustfmt", "clippy", "rust-src"]\n',
        encoding="utf-8",
    )
    gen_b = sibling_closure.compute_sibling_digest(gen_root)
    s_gen_ok = gen_a != gen_b
    scenarios.append(
        {
            "scenario": "updating_nightly_pin_creates_new_qualification_generation",
            "verdict": "pass" if s_gen_ok else "fail",
            "genADigest": gen_a,
            "genBDigest": gen_b,
        }
    )
    if not s_gen_ok:
        findings.append("updating rust-toolchain.toml did not create a new qualification generation digest")

    # 7. Scripts enforce RUSTUP_AUTO_INSTALL=0 and record rustc -Vv.
    scripts_ok = True
    for script_name, tokens in (
        ("qualify.sh", ("RUSTUP_AUTO_INSTALL=0", 'rustup run "$toolchain" rustc -Vv')),
        ("release_qualify.sh", ("RUSTUP_AUTO_INSTALL=0", 'rustup run "$toolchain" rustc -Vv')),
    ):
        sp = repo_root / "scripts" / script_name
        if not sp.is_file():
            scripts_ok = False
            findings.append(f"missing scripts/{script_name}")
        else:
            body = sp.read_text(encoding="utf-8")
            for tok in tokens:
                if tok not in body:
                    scripts_ok = False
                    findings.append(f"scripts/{script_name} missing toolchain seal token: {tok!r}")
    scenarios.append(
        {
            "scenario": "qualification_scripts_seal_rustup_and_log_rustc_vv",
            "verdict": "pass" if scripts_ok else "fail",
        }
    )

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-004",
        "invariantTitle": "latest qualified nightly",
        "beadId": "fss-x4a.29.16.4",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "acceptedChannel": pin_channel_file,
        "liveRustcIdentity": live_vv_parsed,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_darwin_arm64_and_windows_msvc_host_rustc_vv_checks",
        ],
        "recoveryGuidance": (
            "REL-INV-004 verified: dated nightly pin, live rustc -Vv/components, non-auto-promotion probe, and generation isolation hold"
            if not findings
            else "align rust-toolchain.toml, architecture/local_qualification.toml, and installed host nightly components"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_004_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def parse_dsr_asset_contract(yaml_path: Path) -> dict[str, Any]:
    """Stdlib-only parser for `release_contract` exact assets in `docs/dsr/franken_surveillance_system.yaml`."""
    lines = yaml_path.read_text(encoding="utf-8").splitlines()
    target_triples: dict[str, str] = {}
    primary_assets: dict[str, str] = {}
    additional_assets: list[str] = []
    section: str | None = None
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0 and stripped.endswith(":"):
            section = stripped[:-1]
            continue
        if section == "target_triples" and indent == 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            target_triples[k.strip()] = v.strip()
        elif section == "release_contract":
            if indent == 2 and stripped.startswith("exact_primary_assets:"):
                section = "exact_primary_assets"
            elif indent == 2 and stripped.startswith("exact_additional_assets:"):
                section = "exact_additional_assets"
        elif section == "exact_primary_assets":
            if indent <= 2:
                section = "exact_additional_assets" if stripped.startswith("exact_additional_assets:") else None
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                primary_assets[k.strip()] = v.strip()
        elif section == "exact_additional_assets":
            if indent <= 2:
                section = None
            elif stripped.startswith("- "):
                additional_assets.append(stripped[2:].strip())
    return {
        "targetTriples": target_triples,
        "exactPrimaryAssets": primary_assets,
        "exactAdditionalAssets": additional_assets,
    }


def check_rel_inv_007(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-007 — exact asset contract`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative doc & local_qualification.toml traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-007",
        "exact asset contract",
        (
            "one exact primary asset name",
            "discovery-based uploads are forbidden",
            "sole common-asset publisher",
            "any extra or missing basename remains a hard failure",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    art_cfg: dict[str, Any] = cfg.get("artifact_contract", {}) if isinstance(cfg, dict) else {}
    required_siblings = {"sha256", "signature", "sbom", "provenance", "source_manifest", "qualification_receipt", "license_inventory"}
    cfg_ok = True
    if art_cfg.get("exact_asset_enumeration") is not True:
        cfg_ok = False
        findings.append("local_qualification.toml [artifact_contract]: exact_asset_enumeration must be true")
    if art_cfg.get("root_last") is not True:
        cfg_ok = False
        findings.append("local_qualification.toml [artifact_contract]: root_last must be true")
    declared_siblings = set(art_cfg.get("required_siblings") or [])
    missing_sibs = sorted(required_siblings - declared_siblings)
    if missing_sibs:
        cfg_ok = False
        findings.append(f"local_qualification.toml [artifact_contract] missing required_siblings: {missing_sibs}")
    scenarios.append({"scenario": "artifact_contract_config_flags", "verdict": "pass" if cfg_ok else "fail"})

    # 2. DSR exact basename bijection, version-independence, zero wildcards, and single common-asset authority.
    dsr_yaml = repo_root / "docs" / "dsr" / "franken_surveillance_system.yaml"
    dsr_ok = True
    contract: dict[str, Any] = {}
    if not dsr_yaml.is_file():
        dsr_ok = False
        findings.append(f"missing DSR release contract file: {dsr_yaml}")
    else:
        contract = parse_dsr_asset_contract(dsr_yaml)
        triples = contract["targetTriples"]
        primaries = contract["exactPrimaryAssets"]
        additionals = contract["exactAdditionalAssets"]
        if not triples or set(triples.keys()) != set(primaries.keys()):
            dsr_ok = False
            findings.append(f"DSR target_triples keys {sorted(triples)} != exact_primary_assets keys {sorted(primaries)}")
        all_names = list(primaries.values()) + list(additionals)
        if len(all_names) != len(set(all_names)):
            dsr_ok = False
            findings.append("DSR release contract contains duplicate asset basenames across lanes")
        for name in all_names:
            if any(ch in name for ch in ("*", "?", "[", "]", "/")):
                dsr_ok = False
                findings.append(f"DSR asset basename uses forbidden glob/path syntax: {name!r}")
        expected_support_suffixes = (
            ".build.json",
            ".verification.json",
            ".stage-sha256.txt",
            ".sbom.spdx.json",
            ".license-inventory.json",
            ".provenance.intoto.json",
            ".qualification.json",
            ".sha256sums.txt",
        )
        expected_additional_set: set[str] = {
            "fss-source.tar.xz",
            "fss-source.tar.xz.sha256",
            "fss-source.manifest.json",
        }
        common_authorities = []
        for platform_key, triple in triples.items():
            ext = ".zip" if "windows" in triple else ".tar.xz"
            expected_primary = f"fss-{triple}{ext}"
            if primaries.get(platform_key) != expected_primary:
                dsr_ok = False
                findings.append(
                    f"DSR primary asset mismatch for {platform_key}: expected {expected_primary!r}, got {primaries.get(platform_key)!r}"
                )
            for suf in expected_support_suffixes:
                expected_additional_set.add(f"fss-{triple}{suf}")
            ctx = release_artifacts.Context(
                version="0.0.1",
                target=triple,
                stage=work_dir / "s",
                artifacts=work_dir / "a",
                receipts=work_dir / "r",
                source_date_epoch=0,
            )
            if ctx.common_asset_authority:
                common_authorities.append(triple)
        if common_authorities != ["x86_64-unknown-linux-gnu"]:
            dsr_ok = False
            findings.append(f"sole common-asset authority violated: got {common_authorities}")
        if set(additionals) != expected_additional_set:
            dsr_ok = False
            extra = sorted(set(additionals) - expected_additional_set)
            missing = sorted(expected_additional_set - set(additionals))
            findings.append(f"DSR exact_additional_assets drift: extra={extra} missing={missing}")
    scenarios.append(
        {
            "scenario": "dsr_exact_basename_bijection_and_sole_common_authority",
            "verdict": "pass" if dsr_ok else "fail",
            "primaryCount": len(contract.get("exactPrimaryAssets", {})),
            "additionalCount": len(contract.get("exactAdditionalAssets", [])),
        }
    )

    # 3. Leftover atomic temp file and symlink refusal in release_artifacts.py.
    temp_dir = work_dir / "leftover-temp-check"
    temp_dir.mkdir(parents=True, exist_ok=True)
    (temp_dir / "fss-x86_64-unknown-linux-gnu.tar.xz").write_bytes(b"clean")
    (temp_dir / ".fss-x86_64-unknown-linux-gnu.qualification.json.tmp.abcd1234").write_bytes(b"crash-leftover")
    leftover_refused = False
    try:
        release_artifacts.release_artifact_files(temp_dir)
    except release_artifacts.LeftoverAtomicTempFileError:
        leftover_refused = True
    scenarios.append(
        {
            "scenario": "leftover_atomic_temp_file_refused_in_artifacts",
            "verdict": "pass" if leftover_refused else "fail",
        }
    )
    if not leftover_refused:
        findings.append("release_artifacts.release_artifact_files failed to refuse leftover atomic temp file")

    sym_dir = work_dir / "symlink-check"
    sym_dir.mkdir(parents=True, exist_ok=True)
    target_real = work_dir / "outside-target.bin"
    target_real.write_bytes(b"external")
    (sym_dir / "sneaky-link.tar.xz").symlink_to(target_real)
    symlink_refused = False
    try:
        release_artifacts.release_artifact_files(sym_dir)
    except ValueError as exc:
        if "symlink" in str(exc).lower():
            symlink_refused = True
    scenarios.append(
        {
            "scenario": "symlink_input_refused_in_release_artifacts",
            "verdict": "pass" if symlink_refused else "fail",
        }
    )
    if not symlink_refused:
        findings.append("release_artifacts.release_artifact_files failed to refuse symlink input")

    # 4-8. Publication exact-asset enumeration matrix via release_publication.publish_release.
    basis = sha256_bytes(b"contract_basis:fss.rel_inv_007.v1")
    enumerated = (
        "fss-x86_64-unknown-linux-gnu.tar.xz",
        "fss-x86_64-unknown-linux-gnu.tar.xz.sha256",
        "fss-x86_64-unknown-linux-gnu.qualification.json",
    )

    def _run_pub_case(name: str, files: dict[str, bytes], expected: tuple[str, ...]) -> tuple[dict[str, Any], bool]:
        sub = work_dir / f"pub-{name}"
        art = sub / "artifacts"
        art.mkdir(parents=True, exist_ok=True)
        for fname, content in files.items():
            (art / fname).write_bytes(content)
        pub_cfg = release_publication.PublishConfig(
            release_id=f"rel:inv007:{name}",
            version="0.7.0",
            artifacts_dir=art,
            remote_store_dir=sub / "remote",
            state_dir=sub / "state",
            principal="operator:rel-inv-007",
            capability="release:publish",
            lease_fence=1,
            builder_identity="builder:native-01",
            signer_identity="signer:hsm-01",
            contract_basis_digest=basis,
            toolchain_id="nightly-2026-08-31",
            expected_assets=expected,
        )
        res = release_publication.publish_release(pub_cfg)
        root_absent = not (sub / "remote" / "root" / release_publication.ROOT_MANIFEST_NAME).exists()
        return res, root_absent

    base_files = {
        "fss-x86_64-unknown-linux-gnu.tar.xz": b"exact-primary-payload",
        "fss-x86_64-unknown-linux-gnu.tar.xz.sha256": b"deadbeef  fss-x86_64-unknown-linux-gnu.tar.xz\n",
        "fss-x86_64-unknown-linux-gnu.qualification.json": b'{"schema":"fss.qualification_root.v2"}\n',
    }

    exact_res, exact_root_absent = _run_pub_case("exact-match", base_files, enumerated)
    s_exact = exact_res.get("state") == "published" and (not exact_root_absent)
    scenarios.append({"scenario": "exact_enumerated_asset_set_publishes", "verdict": "pass" if s_exact else "fail", "state": exact_res.get("state")})
    if not s_exact:
        findings.append(f"exact enumerated asset publish failed: {exact_res}")

    extra_files = dict(base_files)
    extra_files["discovery-extra-junk.bin"] = b"unenumerated-upload"
    extra_res, extra_root_absent = _run_pub_case("extra-asset", extra_files, enumerated)
    s_extra = (
        extra_res.get("state") != "published"
        and extra_res.get("errorCode") == "asset_set_mismatch"
        and "discovery-extra-junk.bin" in str(extra_res.get("detail", ""))
        and extra_root_absent
    )
    scenarios.append({"scenario": "extra_unenumerated_asset_refused", "verdict": "pass" if s_extra else "fail", "errorCode": extra_res.get("errorCode")})
    if not s_extra:
        findings.append(f"extra asset refusal failed: {extra_res}")

    missing_files = {k: v for k, v in base_files.items() if k != "fss-x86_64-unknown-linux-gnu.qualification.json"}
    miss_res, miss_root_absent = _run_pub_case("missing-asset", missing_files, enumerated)
    s_miss = (
        miss_res.get("state") != "published"
        and miss_res.get("errorCode") == "asset_set_mismatch"
        and "fss-x86_64-unknown-linux-gnu.qualification.json" in str(miss_res.get("detail", ""))
        and miss_root_absent
    )
    scenarios.append({"scenario": "missing_enumerated_asset_refused", "verdict": "pass" if s_miss else "fail", "errorCode": miss_res.get("errorCode")})
    if not s_miss:
        findings.append(f"missing asset refusal failed: {miss_res}")

    secret_files = dict(base_files)
    secret_files[".env"] = b"SECRET_TOKEN=must-never-publish\n"
    secret_res, secret_root_absent = _run_pub_case("secret-asset", secret_files, enumerated + (".env",))
    s_secret = (
        secret_res.get("state") != "published"
        and secret_res.get("errorCode") == "forbidden_secret_asset"
        and secret_root_absent
    )
    scenarios.append({"scenario": "secret_like_asset_refused_even_if_enumerated", "verdict": "pass" if s_secret else "fail", "errorCode": secret_res.get("errorCode")})
    if not s_secret:
        findings.append(f"secret-like asset refusal failed: {secret_res}")

    collision_files = dict(base_files)
    collision_files[release_publication.ROOT_MANIFEST_NAME] = b'{"forged":true}\n'
    coll_res, coll_root_absent = _run_pub_case("root-collision", collision_files, enumerated + (release_publication.ROOT_MANIFEST_NAME,))
    s_coll = (
        coll_res.get("state") != "published"
        and coll_res.get("errorCode") == "reserved_root_name_in_payloads"
        and coll_root_absent
    )
    scenarios.append({"scenario": "reserved_root_basename_collision_refused", "verdict": "pass" if s_coll else "fail", "errorCode": coll_res.get("errorCode")})
    if not s_coll:
        findings.append(f"reserved root collision refusal failed: {coll_res}")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-007",
        "invariantTitle": "exact asset contract",
        "beadId": "fss-x4a.29.16.7",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_github_releases_api_upload_collision_check",
        ],
        "recoveryGuidance": (
            "REL-INV-007 verified: exact version-independent basenames, sole Linux common-asset authority, and extra/missing/temp/symlink/secret refusals hold"
            if not findings
            else "align docs/dsr/franken_surveillance_system.yaml, release_artifacts.py, and release_publication.py exact asset sets"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_007_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def _inspect_workflow_commands(wf_path: Path, required_prefix: str) -> tuple[bool, list[str], list[str]]:
    """Checks that a core workflow file contains zero multiline `run:` blocks,
    zero `secrets.` references, and every `run:` command delegates exclusively
    to `required_prefix`."""
    if not wf_path.is_file():
        return False, [], [f"missing core workflow {wf_path}"]
    text = wf_path.read_text(encoding="utf-8")
    commands: list[str] = []
    errs: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if "secrets." in stripped and not stripped.startswith("#"):
            errs.append(f"{wf_path.name}:{lineno}: forbidden inline secrets reference")
        if stripped.startswith("run:"):
            rhs = stripped.split("run:", 1)[1].strip()
            if rhs in ("|", ">", "|-", ">-", "|+", ">+"):
                errs.append(f"{wf_path.name}:{lineno}: forbidden multiline run block")
            elif not rhs.startswith(required_prefix):
                errs.append(
                    f"{wf_path.name}:{lineno}: run step {rhs!r} does not delegate to {required_prefix!r}"
                )
            else:
                commands.append(rhs)
    if not commands:
        errs.append(f"{wf_path.name}: no run steps delegating to {required_prefix!r}")
    return (not errs), commands, errs


def check_rel_inv_001(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-001 — one qualification contract`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative doc & local_qualification.toml traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-001",
        "one qualification contract",
        (
            "local direct execution",
            "same repository-owned qualification commands",
            "separate shell logic or weaker profiles",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    cfg_ok = True
    declared_lanes: set[str] = set()
    if cfg is not None:
        if cfg.get("repository_entrypoint") != "scripts/qualify.sh":
            cfg_ok = False
            findings.append(f"repository_entrypoint must be 'scripts/qualify.sh', got {cfg.get('repository_entrypoint')!r}")
        if cfg.get("workflow_yaml_role") != "portable_executable_specification_only":
            cfg_ok = False
            findings.append(f"workflow_yaml_role must be 'portable_executable_specification_only', got {cfg.get('workflow_yaml_role')!r}")
        if cfg.get("authority") != "local_dsr_receipt":
            cfg_ok = False
            findings.append(f"authority must be 'local_dsr_receipt', got {cfg.get('authority')!r}")
        for row in cfg.get("lane") or []:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                declared_lanes.add(row["id"])
        for req_lane in ("QL-POLICY-001", "QL-RUST-001", "QL-RELEASE-001"):
            if req_lane not in declared_lanes:
                cfg_ok = False
                findings.append(f"local_qualification.toml missing required lane {req_lane}")
    else:
        cfg_ok = False
    scenarios.append({"scenario": "single_entrypoint_and_lane_registry_config", "verdict": "pass" if cfg_ok else "fail", "laneCount": len(declared_lanes)})

    # 2. Core workflow portability & strict delegation (ci.yml -> qualify.sh, release.yml -> release_qualify.sh).
    ci_ok, ci_cmds, ci_errs = _inspect_workflow_commands(
        repo_root / ".github" / "workflows" / "ci.yml",
        "bash scripts/qualify.sh ",
    )
    rel_ok, rel_cmds, rel_errs = _inspect_workflow_commands(
        repo_root / ".github" / "workflows" / "release.yml",
        "bash scripts/release_qualify.sh ",
    )
    findings.extend(ci_errs)
    findings.extend(rel_errs)
    scenarios.append(
        {
            "scenario": "core_workflows_delegate_only_to_repo_scripts",
            "verdict": "pass" if (ci_ok and rel_ok) else "fail",
            "ciCommands": ci_cmds,
            "releaseCommands": rel_cmds,
        }
    )

    # 3. Honest visibility of supplementary workflow portability drift (never hidden or suppressed).
    wf_dir = repo_root / ".github" / "workflows"
    supplementary_drift: list[dict[str, Any]] = []
    secrets_in_any_workflow: list[str] = []
    if wf_dir.is_dir():
        for wf in sorted(wf_dir.glob("*.yml")):
            if wf.name in ("ci.yml", "release.yml"):
                continue
            multiline_lines: list[int] = []
            for lineno, raw in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                st = raw.strip()
                if "secrets." in st and not st.startswith("#"):
                    secrets_in_any_workflow.append(f"{wf.name}:{lineno}")
                if st.startswith("run:") and st.split("run:", 1)[1].strip() in ("|", ">", "|-", ">-", "|+", ">+"):
                    multiline_lines.append(lineno)
            if multiline_lines:
                supplementary_drift.append({"workflow": wf.name, "multilineRunLines": multiline_lines})
    if secrets_in_any_workflow:
        findings.append(f"forbidden inline secrets reference in workflows: {secrets_in_any_workflow}")
    scenarios.append(
        {
            "scenario": "supplementary_workflows_audited_honestly_and_secret_free",
            "verdict": "pass" if not secrets_in_any_workflow else "fail",
            "supplementaryDriftCount": len(supplementary_drift),
        }
    )

    # 4. DSR transport parity (`docs/dsr/franken_surveillance_system.yaml` + `scripts/dsr-quality-check.sh`).
    dsr_ok = True
    dsr_yaml = repo_root / "docs" / "dsr" / "franken_surveillance_system.yaml"
    dsr_check_sh = repo_root / "scripts" / "dsr-quality-check.sh"
    if not dsr_yaml.is_file():
        dsr_ok = False
        findings.append(f"missing DSR config: {dsr_yaml}")
    else:
        dsr_text = dsr_yaml.read_text(encoding="utf-8")
        for expected_cmd in (
            "build_cmd: bash scripts/release_qualify.sh all",
            "- bash scripts/qualify.sh --lane full",
            "- bash scripts/release_qualify.sh release-preflight",
        ):
            if expected_cmd not in dsr_text:
                dsr_ok = False
                findings.append(f"DSR config missing canonical repo command: {expected_cmd!r}")
    if not dsr_check_sh.is_file():
        dsr_ok = False
        findings.append(f"missing DSR quality check wrapper: {dsr_check_sh}")
    else:
        sh_text = dsr_check_sh.read_text(encoding="utf-8")
        if "bash scripts/qualify.sh policy" not in sh_text:
            dsr_ok = False
            findings.append("scripts/dsr-quality-check.sh must invoke 'bash scripts/qualify.sh policy'")
    scenarios.append({"scenario": "dsr_transport_invokes_exact_repo_entrypoints", "verdict": "pass" if dsr_ok else "fail"})

    # 5. Live repo scripts (`qualify.sh`, `release_qualify.sh`) expose canonical CLI & refuse unknown lanes (exit 4).
    live_cli_ok = True
    qual_sh = repo_root / "scripts" / "qualify.sh"
    rel_qual_sh = repo_root / "scripts" / "release_qualify.sh"
    if qual_sh.is_file() and rel_qual_sh.is_file():
        p_help_q = subprocess.run(["bash", str(qual_sh), "--help"], capture_output=True, text=True, timeout=30)
        p_help_r = subprocess.run(["bash", str(rel_qual_sh), "--help"], capture_output=True, text=True, timeout=30)
        p_bogus = subprocess.run(
            ["bash", str(qual_sh), "--no-receipt", "weaker-nonexistent-lane"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if p_help_q.returncode != 0 or p_help_r.returncode != 0 or p_bogus.returncode != 4:
            live_cli_ok = False
            findings.append(
                f"qualification entrypoint CLI check failed: q_help={p_help_q.returncode} r_help={p_help_r.returncode} bogus_rc={p_bogus.returncode}"
            )
    else:
        live_cli_ok = False
        findings.append("missing scripts/qualify.sh or scripts/release_qualify.sh")
    scenarios.append({"scenario": "repo_entrypoints_help_and_unknown_lane_refusal", "verdict": "pass" if live_cli_ok else "fail"})

    # 6. Receipt lane-ID bijection: every lane in qualification_receipt.LANE_IDS exists in local_qualification.toml.
    receipt_lanes_ok = True
    if declared_lanes:
        unmapped = sorted(set(qualification_receipt.LANE_IDS.values()) - declared_lanes)
        if unmapped:
            receipt_lanes_ok = False
            findings.append(f"qualification_receipt.LANE_IDS references undeclared lanes: {unmapped}")
    else:
        receipt_lanes_ok = False
    scenarios.append({"scenario": "receipt_lane_ids_match_local_qualification_toml", "verdict": "pass" if receipt_lanes_ok else "fail"})

    # 7. Adversarial inline weaker workflow fails closed in `_inspect_workflow_commands`.
    adv_wf = work_dir / "adversarial_weaker_ci.yml"
    adv_wf.write_text(
        "jobs:\n  fast:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test --no-fail-fast\n",
        encoding="utf-8",
    )
    adv_ok, _, adv_errs = _inspect_workflow_commands(adv_wf, "bash scripts/qualify.sh ")
    s_adv = (not adv_ok) and bool(adv_errs)
    scenarios.append({"scenario": "adversarial_inline_weaker_profile_refused", "verdict": "pass" if s_adv else "fail"})
    if not s_adv:
        findings.append("adversarial inline weaker workflow was not rejected")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-001",
        "invariantTitle": "one qualification contract",
        "beadId": "fss-x4a.29.16.1",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "supplementaryWorkflowDrift": supplementary_drift,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_act_container_and_github_hosted_runner_replay",
        ],
        "recoveryGuidance": (
            "REL-INV-001 verified: local direct, DSR, and core CI/release workflows invoke the exact repository qualification scripts"
            if not findings
            else "restore scripts/qualify.sh and scripts/release_qualify.sh as the sole commands in DSR and core workflow specs"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_001_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def evaluate_clean_source_snapshot(git_dir: Path) -> dict[str, Any]:
    """Evaluates whether `git_dir` satisfies REL-INV-002 clean-source identity."""
    def _git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=git_dir,
            capture_output=True,
            text=True,
            timeout=30,
        )

    # Match qualification_source: an export under a checkout cannot inherit
    # its parent's identity, and the tree must come from the resolved commit.
    root = _git("rev-parse", "--show-toplevel")
    if root.returncode or Path(root.stdout.rstrip("\n")).resolve() != git_dir.resolve():
        return {"ok": False, "state": "invalid_git_repo", "findings": ["expected a Git root"]}
    head = _git("rev-parse", "--verify", "HEAD^{commit}")
    if head.returncode:
        return {"ok": False, "state": "invalid_git_repo", "findings": ["failed resolving HEAD"]}
    tree = _git("rev-parse", "--verify", head.stdout.strip() + "^{tree}")
    if tree.returncode:
        return {"ok": False, "state": "invalid_git_repo", "findings": ["failed resolving HEAD/tree"]}

    findings: list[str] = []
    error_codes: list[str] = []
    if _git("diff", "--quiet").returncode != 0:
        error_codes.append("dirty_tracked_modification")
        findings.append("uncommitted tracked working-tree modifications present")
    if _git("diff", "--cached", "--quiet").returncode != 0:
        error_codes.append("dirty_staged_change")
        findings.append("staged uncommitted changes present")
    status = _git("--no-optional-locks", "status", "--porcelain", "--untracked-files=all",
                  "--ignored=matching", "--ignore-submodules=none")
    if status.returncode:
        error_codes.append("git_status_failed")
        findings.append("could not verify checkout cleanliness")
    lines = status.stdout.splitlines()
    if any(line.startswith("?? ") for line in lines):
        error_codes.append("dirty_untracked_file")
        findings.append("untracked file present")
    if not error_codes and any(not line.startswith("!! ") for line in lines):
        error_codes.append("dirty_tracked_modification")
        findings.append("checkout changed during source verification")
    ignored_files = [line[3:] for line in lines if line.startswith("!! ")]
    if ignored_files:
        error_codes.append("ignored_local_artifact_present")
        findings.append(f"ignored local developer artifact(s) present: {ignored_files}")
    fsck = _git("fsck", "--full")
    if fsck.returncode != 0:
        error_codes.append("git_fsck_failed")
        findings.append(f"git fsck --full failed: {fsck.stderr.strip()}")
    final_head = _git("rev-parse", "--verify", "HEAD")
    if final_head.returncode or final_head.stdout != head.stdout:
        error_codes.append("source_commit_changed")
        findings.append("HEAD changed during source verification")

    return {
        "ok": not findings,
        "state": "clean" if not findings else "rejected_dirty_source",
        "sourceCommit": head.stdout.strip(),
        "sourceTree": tree.stdout.strip(),
        "errorCodes": error_codes,
        "findings": findings,
    }


def check_rel_inv_002(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-002 — clean source identity`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    # 1. Normative doc & local_qualification.toml traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-002",
        "clean source identity",
        (
            "clean immutable source snapshot",
            "exact commit/tag",
            "uncommitted files",
            "developer checkout state",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    cfg_ok = cfg is not None and cfg.get("clean_snapshot_required") is True
    if not cfg_ok:
        findings.append("local_qualification.toml: clean_snapshot_required must be true")
    scenarios.append({"scenario": "clean_snapshot_required_config_flag", "verdict": "pass" if cfg_ok else "fail"})

    # 2. Verify repository scripts enforce clean-tree gates & tracked-only source archival.
    scripts_ok = True
    for rel, tokens in (
        ("scripts/qualify.sh", (
            "clean_tree_lane()", "git status --porcelain --untracked-files=all",
            "qualification_source()", '[[ "$top" -ef "$ROOT" ]]',
            "git rev-parse --verify 'HEAD^{commit}'", 'git rev-parse --verify "$commit^{tree}"',
            'entry_source="$(qualification_source)"', 'exit_source="$(qualification_source)"',
            '[[ "$entry_source" != "$exit_source" ]]',
        )),
        ("scripts/release_qualify.sh", ("git diff --quiet", "git diff --cached --quiet", "git status --porcelain --untracked-files=normal", "git fsck --full", "scripts/manifest_audit.py")),
        ("scripts/release_artifacts.py", ("git", "ls-files", "source_manifest")),
        ("scripts/manifest_audit.py", ("MANIFEST.sha256", "MANIFEST.delta.sha256", "ManifestError")),
    ):
        p = repo_root / rel
        if not p.is_file():
            scripts_ok = False
            findings.append(f"missing clean-source enforcement script: {rel}")
        else:
            body = p.read_text(encoding="utf-8")
            for tok in tokens:
                if tok not in body:
                    scripts_ok = False
                    findings.append(f"{rel} missing clean-source enforcement token: {tok!r}")
    scenarios.append({"scenario": "repo_scripts_enforce_clean_tree_and_manifest_custody", "verdict": "pass" if scripts_ok else "fail"})

    # 3-8. Live synthetic git repository clean-vs-dirty-vs-isolated-snapshot matrix.
    synth_git = work_dir / "synth-repo"
    synth_git.mkdir(parents=True, exist_ok=True)
    git_env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "GIT_AUTHOR_NAME": "FSS Conformance",
        "GIT_AUTHOR_EMAIL": "conformance@fss.local",
        "GIT_COMMITTER_NAME": "FSS Conformance",
        "GIT_COMMITTER_EMAIL": "conformance@fss.local",
        "GIT_AUTHOR_DATE": "1788134400 +0000",
        "GIT_COMMITTER_DATE": "1788134400 +0000",
    }

    def _run_git(*args: str, cwd: Path = synth_git) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=cwd, env=git_env, capture_output=True, text=True, check=True, timeout=30)

    _run_git("init", "-q")
    (synth_git / ".gitignore").write_text("*.local\n", encoding="utf-8")
    (synth_git / "README.md").write_text("# Synthetic FSS Snapshot\n", encoding="utf-8")
    (synth_git / "Cargo.lock").write_text("# lock v1\n", encoding="utf-8")
    _run_git("add", ".gitignore", "README.md", "Cargo.lock")
    _run_git("commit", "-q", "-m", "chore: initial clean snapshot")

    # 3. Clean commit passes with exact 40-hex commit & tree identity.
    clean_eval = evaluate_clean_source_snapshot(synth_git)
    s_clean = (
        clean_eval["ok"]
        and clean_eval["state"] == "clean"
        and len(clean_eval["sourceCommit"]) == 40
        and len(clean_eval["sourceTree"]) == 40
    )
    scenarios.append({"scenario": "clean_immutable_commit_accepted", "verdict": "pass" if s_clean else "fail", "sourceCommit": clean_eval.get("sourceCommit")})
    if not s_clean:
        findings.append(f"clean synthetic repo failed evaluation: {clean_eval}")

    # 4. Uncommitted tracked modification fails closed.
    readme_orig = (synth_git / "README.md").read_bytes()
    (synth_git / "README.md").write_text("# Dirty developer edit\n", encoding="utf-8")
    dirty_mod = evaluate_clean_source_snapshot(synth_git)
    s_mod = (not dirty_mod["ok"]) and "dirty_tracked_modification" in dirty_mod["errorCodes"]
    scenarios.append({"scenario": "uncommitted_tracked_modification_refused", "verdict": "pass" if s_mod else "fail"})
    if not s_mod:
        findings.append(f"uncommitted modification not refused: {dirty_mod}")

    # 5. Staged uncommitted change fails closed.
    _run_git("add", "README.md")
    dirty_staged = evaluate_clean_source_snapshot(synth_git)
    s_staged = (not dirty_staged["ok"]) and "dirty_staged_change" in dirty_staged["errorCodes"]
    scenarios.append({"scenario": "staged_uncommitted_change_refused", "verdict": "pass" if s_staged else "fail"})
    if not s_staged:
        findings.append(f"staged uncommitted change not refused: {dirty_staged}")
    _run_git("reset", "-q", "HEAD", "README.md")
    (synth_git / "README.md").write_bytes(readme_orig)

    # 6. Untracked file fails closed.
    untracked_file = synth_git / "scratch_untracked.tmp"
    untracked_file.write_text("must not enter release\n", encoding="utf-8")
    dirty_untr = evaluate_clean_source_snapshot(synth_git)
    s_untr = (not dirty_untr["ok"]) and "dirty_untracked_file" in dirty_untr["errorCodes"]
    scenarios.append({"scenario": "untracked_file_refused", "verdict": "pass" if s_untr else "fail"})
    if not s_untr:
        findings.append(f"untracked file not refused: {dirty_untr}")

    # 7. Ignored local developer artifact fails strict checkout cleanliness check.
    ignored_file = synth_git / "developer_secret.local"
    ignored_file.write_text("LOCAL_DEV_ONLY=1\n", encoding="utf-8")
    dirty_ign = evaluate_clean_source_snapshot(synth_git)
    s_ign = (not dirty_ign["ok"]) and "ignored_local_artifact_present" in dirty_ign["errorCodes"]
    scenarios.append({"scenario": "ignored_local_artifact_detected_in_checkout", "verdict": "pass" if s_ign else "fail"})
    if not s_ign:
        findings.append(f"ignored local artifact not detected: {dirty_ign}")

    # 8. Isolated clean snapshot via `git archive HEAD` excludes untracked, ignored, and dirty files.
    snap_tar = work_dir / "isolated-snapshot.tar"
    subprocess.run(
        ["git", "archive", "--format=tar", f"--output={snap_tar}", "HEAD"],
        cwd=synth_git,
        env=git_env,
        check=True,
        timeout=30,
    )
    import tarfile as _tarfile
    with _tarfile.open(snap_tar, "r") as tf:
        archived_names = sorted(m.name for m in tf.getmembers() if m.isfile())
    s_iso = (
        archived_names == [".gitignore", "Cargo.lock", "README.md"]
        and "scratch_untracked.tmp" not in archived_names
        and "developer_secret.local" not in archived_names
    )
    scenarios.append(
        {
            "scenario": "isolated_snapshot_excludes_untracked_and_ignored_checkout_state",
            "verdict": "pass" if s_iso else "fail",
            "archivedFiles": archived_names,
        }
    )
    if not s_iso:
        findings.append(f"isolated snapshot leaked checkout state: {archived_names}")

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-002",
        "invariantTitle": "clean source identity",
        "beadId": "fss-x4a.29.16.2",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_remote_dsr_host_clone_and_fsck_drill",
        ],
        "recoveryGuidance": (
            "REL-INV-002 verified: clean immutable source snapshots are enforced and dirty/untracked/ignored checkout state is excluded"
            if not findings
            else "restore clean_snapshot_required=true and git/manifest clean-tree preflight gates"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_002_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


_WORKFLOW_BADGE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"actions/workflows/[^)\s]+/badge\.svg", re.IGNORECASE),
    re.compile(r"img\.shields\.io/github/actions/workflow/status/", re.IGNORECASE),
    re.compile(r"img\.shields\.io/github/workflow/status/", re.IGNORECASE),
    re.compile(r"travis-ci\.(?:org|com)/[^)\s]+\.svg", re.IGNORECASE),
    re.compile(r"circleci\.com/[^)\s]+\.svg", re.IGNORECASE),
)

_UNBACKED_READINESS_BADGE_PATTERN = re.compile(
    r"img\.shields\.io/badge/status-(?:production|ga|qualified|fully(?:%20|\s)qualified|release(?:d|(?:%20|\s)ready))",
    re.IGNORECASE,
)


def audit_readme_badges_and_claims(readme_text: str) -> dict[str, Any]:
    """Audits README text against REL-INV-009: workflow status badges are never
    readiness claims, and unbacked production/qualified status badges are refused."""
    findings: list[str] = []
    workflow_badges: list[str] = []
    for pat in _WORKFLOW_BADGE_PATTERNS:
        for match in pat.findall(readme_text):
            workflow_badges.append(match)
    if workflow_badges:
        findings.append(
            f"README contains hosted workflow status badge(s) forbidden as readiness claims (REL-INV-009): {sorted(set(workflow_badges))}"
        )

    unbacked_badges = _UNBACKED_READINESS_BADGE_PATTERN.findall(readme_text)
    if unbacked_badges:
        findings.append(
            f"README contains unbacked production/qualified status badge(s) (REL-INV-009): {sorted(set(unbacked_badges))}"
        )

    has_status_doc = "IMPLEMENTATION_STATUS.md" in readme_text
    has_cap_cmd = "fss capabilities --json" in readme_text
    if not has_status_doc or not has_cap_cmd:
        findings.append(
            "README must reference both IMPLEMENTATION_STATUS.md and `fss capabilities --json` for receipt-backed status"
        )

    return {
        "ok": not findings,
        "workflowBadgesFound": sorted(set(workflow_badges)),
        "unbackedReadinessBadgesFound": sorted(set(unbacked_badges)),
        "hasHonestStatusPointers": has_status_doc and has_cap_cmd,
        "findings": findings,
    }


def check_rel_inv_009(repo_root: Path, work_dir: Path) -> dict[str, Any]:
    """Executable conformance proof for `REL-INV-009 — claims come from receipts`."""
    work_dir.mkdir(parents=True, exist_ok=True)
    findings: list[str] = []
    scenarios: list[dict[str, Any]] = []

    ts_now = dt.datetime(2026, 11, 22, 12, 0, 0, tzinfo=dt.timezone.utc)
    basis = sha256_bytes(b"contract_basis:fss.rel_inv_009.v1")

    # 1. Normative source & local_qualification.toml traceability.
    doc_check = _check_doc_invariant(
        repo_root,
        "REL-INV-009",
        "claims come from receipts",
        (
            "readme badges",
            "retained proof bundles",
            "workflow status badge",
            "not a readiness claim",
        ),
    )
    if not doc_check["ok"]:
        findings.extend(doc_check["findings"])

    cfg, toml_sha, toml_errs = _load_local_qual_toml(repo_root)
    findings.extend(toml_errs)
    cfg_ok = True
    if cfg is None:
        cfg_ok = False
    else:
        if cfg.get("authority") != "local_dsr_receipt":
            cfg_ok = False
            findings.append("local_qualification.toml: authority must be 'local_dsr_receipt'")
        if cfg.get("workflow_yaml_role") != "portable_executable_specification_only":
            cfg_ok = False
            findings.append("local_qualification.toml: workflow_yaml_role must be 'portable_executable_specification_only'")
        if cfg.get("github_hosted_required") is not False:
            cfg_ok = False
            findings.append("local_qualification.toml: github_hosted_required must be false")
        siblings = set((cfg.get("artifact_contract") or {}).get("required_siblings") or [])
        for req_sib in ("qualification_receipt", "provenance", "source_manifest"):
            if req_sib not in siblings:
                cfg_ok = False
                findings.append(f"local_qualification.toml: artifact_contract.required_siblings missing {req_sib!r}")
    s1 = doc_check["ok"] and cfg_ok
    scenarios.append({"scenario": "normative_doc_and_local_qualification_toml", "verdict": "pass" if s1 else "fail"})

    # 2. Live README badge/status audit + adversarial workflow status badge refusal.
    readme_path = repo_root / "README.md"
    readme_sha: str | None = None
    if not readme_path.is_file():
        s2 = False
        findings.append(f"missing {readme_path}")
    else:
        raw_readme = readme_path.read_bytes()
        readme_sha = sha256_bytes(raw_readme)
        live_readme_audit = audit_readme_badges_and_claims(raw_readme.decode("utf-8"))
        adv_readme_audit = audit_readme_badges_and_claims(
            "# Fake Project\n"
            "![CI](https://github.com/example/fss/actions/workflows/ci.yml/badge.svg)\n"
            "![Status](https://img.shields.io/badge/status-production%20ready-brightgreen)\n"
        )
        s2 = (
            live_readme_audit["ok"]
            and (not adv_readme_audit["ok"])
            and bool(adv_readme_audit["workflowBadgesFound"])
            and bool(adv_readme_audit["unbackedReadinessBadgesFound"])
        )
        if not live_readme_audit["ok"]:
            findings.extend(live_readme_audit["findings"])
        if adv_readme_audit["ok"]:
            findings.append("adversarial README workflow/production badge was not refused")
    scenarios.append({"scenario": "live_readme_badges_and_adversarial_workflow_badge_refusal", "verdict": "pass" if s2 else "fail"})

    # 3. Live repository claim proof bundles & FSS-195 repo audit pass cleanly.
    live_eval = public_claim_evaluator.audit_repository_public_claims(repo_root, as_of_utc=ts_now)
    cpb_ok, cpb_findings, _ = claim_proof_bundle_checker.audit_claim_proof_bundles(repo_root, now=ts_now)
    s3 = bool(live_eval.get("ok")) and cpb_ok
    if not s3:
        findings.append(f"live repository claim proof audit failed: eval_ok={live_eval.get('ok')} cpb_ok={cpb_ok} cpb_findings={len(cpb_findings)}")
    scenarios.append(
        {
            "scenario": "live_repo_public_claims_and_proof_bundles_pass",
            "verdict": "pass" if s3 else "fail",
            "evaluationDigest": live_eval.get("evaluationDigest"),
        }
    )

    # Build isolated deterministic fixture root for executable scenarios 4..11.
    fix_root = work_dir / "fixture-root"
    (fix_root / "architecture").mkdir(parents=True, exist_ok=True)
    regs_present = True
    for reg_name in ("claims.json", "readiness_dimensions.json", "stable_id_resolution.json"):
        src_reg = repo_root / "architecture" / reg_name
        if not src_reg.is_file():
            regs_present = False
            findings.append(f"missing authoritative registry {src_reg}")
        else:
            (fix_root / "architecture" / reg_name).write_bytes(src_reg.read_bytes())

    if regs_present:
        art_dir = fix_root / "qualification-artifacts" / "rel-inv-009"
        art_dir.mkdir(parents=True, exist_ok=True)
        meas_bytes = canonical_json_bytes({"p95Ms": 3.8, "samples": 1000, "invariant": "REL-INV-009"})
        meas_path = art_dir / "slo_measurements.json"
        meas_path.write_bytes(meas_bytes)
        meas_digest = sha256_bytes(meas_bytes)

        def _write_receipt(filename: str, status: str) -> str:
            rec = {
                "schema": qualification_receipt.RECEIPT_SCHEMA,
                "receiptId": f"local:rel-inv-009:{status}",
                "laneId": "QL-PERF-001",
                "sourceCommit": "git:0123456789abcdef0123456789abcdef01234567",
                "sourceTree": sha256_bytes(b"tree:rel-inv-009"),
                "siblingClosureDigest": sha256_bytes(b"siblings:rel-inv-009"),
                "cargoLockDigest": sha256_bytes(b"lock:rel-inv-009"),
                "toolchain": "nightly-2026-08-31",
                "hostIdentity": sha256_bytes(b"host:linux-x86_64"),
                "target": "x86_64-unknown-linux-gnu",
                "features": [],
                "commands": [{"argv": ["scripts/qualify.sh", "--lane", "perf"], "status": status, "outputDigest": meas_digest}],
                "artifactManifestDigest": meas_digest,
                "startedAt": {"earliestNs": 1, "latestNs": 1, "clockBasis": "host-realtime"},
                "finishedAt": {"earliestNs": 2, "latestNs": 2, "clockBasis": "host-realtime"},
                "status": status,
            }
            rel = f"qualification-artifacts/rel-inv-009/{filename}"
            qualification_receipt.write_json_atomic(fix_root / rel, rec, sort_keys=True)
            return rel

        pass_rec_rel = _write_receipt("receipt_passed.json", "passed")
        fail_rec_rel = _write_receipt("receipt_failed.json", "failed")

        def _write_bundle(filename: str, body: dict[str, Any]) -> tuple[str, str]:
            doc = dict(body)
            doc["contentDigest"] = public_claim_evaluator.compute_public_bundle_digest(doc)
            rel = f"qualification-artifacts/rel-inv-009/{filename}"
            qualification_receipt.write_json_atomic(fix_root / rel, doc, sort_keys=True)
            return rel, doc["contentDigest"]

        base_slo_bundle: dict[str, Any] = {
            "schema": "fss.proof_bundle.v1",
            "claimId": "CLAIM-REL009-SLO-001",
            "claimClass": "slo",
            "status": "passed",
            "supportedLevel": "qualified",
            "implementationDirty": False,
            "contractBasisDigest": basis,
            "toolchain": "nightly-2026-08-31",
            "generations": {"model": "gen:model:v1", "ontology": "gen:fss1:v1"},
            "validFromUtc": "2026-11-01T00:00:00Z",
            "expiresAtUtc": "2026-12-31T00:00:00Z",
            "measuredScope": {"targets": ["x86_64-unknown-linux-gnu"], "profiles": ["reference-cpu"]},
            "evidence": {
                "operation_cost_row": "COST-DEC-001",
                "measurement_artifact": "qualification-artifacts/rel-inv-009/slo_measurements.json",
                "environment_manifest": "env:linux-x86_64-ref",
            },
            "artifacts": [{"path": "qualification-artifacts/rel-inv-009/slo_measurements.json", "digest": meas_digest}],
            "qualificationReceiptPath": pass_rec_rel,
            "exclusions": [],
        }
        b_clean_rel, b_clean_dig = _write_bundle("bundle_clean.json", base_slo_bundle)

        b_excl_rel, b_excl_dig = _write_bundle(
            "bundle_excluded.json",
            {
                "schema": "fss.proof_bundle.v1",
                "claimId": "CLAIM-REL009-COMPAT-002",
                "claimClass": "compatibility",
                "status": "passed_with_exclusions",
                "supportedLevel": "qualified",
                "implementationDirty": False,
                "contractBasisDigest": basis,
                "toolchain": "nightly-2026-08-31",
                "generations": {"ontology": "gen:fss1:v1"},
                "validFromUtc": "2026-11-01T00:00:00Z",
                "expiresAtUtc": "2026-12-31T00:00:00Z",
                "measuredScope": {"targets": ["x86_64-unknown-linux-gnu"], "devices": ["tapo-c210-fw1.3.1"]},
                "evidence": {
                    "device_firmware_app_tuple": "tapo-c210-fw1.3.1",
                    "fixture_digest": meas_digest,
                    "conformance_receipt": pass_rec_rel,
                },
                "artifacts": [{"path": "qualification-artifacts/rel-inv-009/slo_measurements.json", "digest": meas_digest}],
                "qualificationReceiptPath": pass_rec_rel,
                "exclusions": ["darwin-arm64-unmeasured", "ptz-control-out-of-scope"],
            },
        )

        auth = public_claim_evaluator.EvaluationAuthority(
            principal="operator:rel-inv-009",
            capability="CAP-CLAIM-EVAL-001",
            as_of_utc=ts_now,
            expected_contract_basis_digest=basis,
            active_generations={"model": "gen:model:v1", "ontology": "gen:fss1:v1"},
        )

        manifest_ok: dict[str, Any] = {
            "schema": public_claim_evaluator.CLAIM_MANIFEST_SCHEMA,
            "claims": [
                {
                    "claimId": "CLAIM-REL009-SLO-001",
                    "claimClass": "slo",
                    "claimLevel": "qualified",
                    "statement": "Decode p95 <= 5ms on x86_64-unknown-linux-gnu reference-cpu",
                    "scope": {"targets": ["x86_64-unknown-linux-gnu"], "profiles": ["reference-cpu"], "readinessDimensions": ["R10"]},
                    "proofBundlePath": b_clean_rel,
                    "proofBundleDigest": b_clean_dig,
                    "contractBasisDigest": basis,
                    "disclosedExclusions": [],
                    "expiresAtUtc": "2026-12-31T00:00:00Z",
                },
                {
                    "claimId": "CLAIM-REL009-COMPAT-002",
                    "claimClass": "compatibility",
                    "claimLevel": "qualified",
                    "statement": "Tapo C210 fw1.3.1 ingest on x86_64-unknown-linux-gnu with exclusions",
                    "scope": {"targets": ["x86_64-unknown-linux-gnu"], "devices": ["tapo-c210-fw1.3.1"], "readinessDimensions": ["R12"]},
                    "proofBundlePath": b_excl_rel,
                    "proofBundleDigest": b_excl_dig,
                    "contractBasisDigest": basis,
                    "disclosedExclusions": ["darwin-arm64-unmeasured", "ptz-control-out-of-scope"],
                    "expiresAtUtc": "2026-12-31T00:00:00Z",
                },
            ],
        }

        # 4. Positive receipt-backed claims + 4-surface parity + atomic bundle write/verify.
        rep_ok = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth)
        surfaces = {s: public_claim_evaluator.project_evaluation(rep_ok, s) for s in ("json", "cli", "mcp", "human")}
        eval_bundle_dir = work_dir / "eval-bundle"
        public_claim_evaluator.write_evaluation_bundle(eval_bundle_dir, rep_ok)
        eval_ver = public_claim_evaluator.verify_evaluation_bundle(eval_bundle_dir)
        s4 = (
            rep_ok["ok"]
            and rep_ok["state"] == "qualified_with_exclusions"
            and rep_ok["summary"]["qualifiedClaims"] == 1
            and rep_ok["summary"]["qualifiedWithExclusionsClaims"] == 1
            and len(surfaces["mcp"]["content"]) == 2
            and "CLAIM-REL009-SLO-001" in surfaces["cli"]
            and "CLAIM-REL009-COMPAT-002" in surfaces["human"]
            and eval_ver["ok"]
            and eval_ver["state"] == "verified"
        )
        scenarios.append(
            {
                "scenario": "positive_receipt_backed_claims_and_four_surface_parity",
                "verdict": "pass" if s4 else "fail",
                "evaluationDigest": rep_ok.get("evaluationDigest"),
            }
        )
        if not s4:
            findings.append(f"positive receipt-backed claim evaluation failed: {rep_ok}")

        # 5. Workflow status badge / prohibited promotion fails closed across BOTH validators.
        wf_stmt_errs = evidence_label_validator.validate_statement(
            {
                "id": "STMT-WF-BADGE-001",
                "label": "FACT",
                "scope": "linux-x86_64",
                "checkedSource": "https://github.com/example/fss/actions/workflows/ci.yml",
                "asOfDate": "2026-11-22",
                "evidenceBasis": "green_unretained_workflow",
            },
            now_utc=ts_now,
        )
        m_prohib = json.loads(json.dumps(manifest_ok))
        m_prohib["claims"][0]["promotionBasis"] = "single_demo_as_readiness"
        rep_prohib = public_claim_evaluator.evaluate_manifest(m_prohib, root=fix_root, authority=auth)
        s5 = (
            any(e["code"] == "ERR-EVIDENCE-FACT-INADMISSIBLE-BASIS-001" for e in wf_stmt_errs)
            and (not rep_prohib["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_PROHIBITED_PROMOTION for f in rep_prohib["findings"])
        )
        scenarios.append({"scenario": "workflow_badge_and_prohibited_promotion_refused", "verdict": "pass" if s5 else "fail"})
        if not s5:
            findings.append("workflow status badge or prohibited promotion was not refused")

        # 6. Dirty checkout, non-passing qualification receipt, and staged non-terminal bundle all fail closed.
        b_dirty_rel, b_dirty_dig = _write_bundle("bundle_dirty.json", {**base_slo_bundle, "implementationDirty": True})
        m_dirty = json.loads(json.dumps(manifest_ok))
        m_dirty["claims"] = [{**m_dirty["claims"][0], "proofBundlePath": b_dirty_rel, "proofBundleDigest": b_dirty_dig}]
        rep_dirty = public_claim_evaluator.evaluate_manifest(m_dirty, root=fix_root, authority=auth)

        b_failrec_rel, b_failrec_dig = _write_bundle("bundle_failrec.json", {**base_slo_bundle, "qualificationReceiptPath": fail_rec_rel})
        m_failrec = json.loads(json.dumps(manifest_ok))
        m_failrec["claims"] = [{**m_failrec["claims"][0], "proofBundlePath": b_failrec_rel, "proofBundleDigest": b_failrec_dig}]
        rep_failrec = public_claim_evaluator.evaluate_manifest(m_failrec, root=fix_root, authority=auth)

        b_staged_rel, b_staged_dig = _write_bundle("bundle_staged.json", {**base_slo_bundle, "status": "staged"})
        m_staged = json.loads(json.dumps(manifest_ok))
        m_staged["claims"] = [{**m_staged["claims"][0], "proofBundlePath": b_staged_rel, "proofBundleDigest": b_staged_dig}]
        rep_staged = public_claim_evaluator.evaluate_manifest(m_staged, root=fix_root, authority=auth)

        s6 = (
            (not rep_dirty["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_DIRTY_CHECKOUT for f in rep_dirty["findings"])
            and (not rep_failrec["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_RECEIPT_NONPASSING for f in rep_failrec["findings"])
            and (not rep_staged["ok"])
            and rep_staged["claims"][0]["state"] == "staged"
        )
        scenarios.append({"scenario": "dirty_checkout_and_nonpassing_receipt_refused", "verdict": "pass" if s6 else "fail"})
        if not s6:
            findings.append("dirty checkout, non-passing receipt, or staged bundle was not refused")

        # 7. Scope widening & wildcard refusal.
        m_widen = json.loads(json.dumps(manifest_ok))
        m_widen["claims"][0]["scope"]["targets"].append("darwin-arm64")
        rep_widen = public_claim_evaluator.evaluate_manifest(m_widen, root=fix_root, authority=auth)

        m_wild = json.loads(json.dumps(manifest_ok))
        m_wild["claims"][0]["scope"]["targets"] = ["*"]
        rep_wild = public_claim_evaluator.evaluate_manifest(m_wild, root=fix_root, authority=auth)

        s7 = (
            (not rep_widen["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_SCOPE_WIDENED for f in rep_widen["findings"])
            and (not rep_wild["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_SCOPE_WILDCARD for f in rep_wild["findings"])
        )
        scenarios.append({"scenario": "scope_widening_and_wildcard_refused", "verdict": "pass" if s7 else "fail"})
        if not s7:
            findings.append("scope widening or wildcard scope was not refused")

        # 8. Hidden exclusion & unconditional downgrade refusal.
        m_hide = json.loads(json.dumps(manifest_ok))
        m_hide["claims"][1]["disclosedExclusions"] = ["ptz-control-out-of-scope"]
        rep_hide = public_claim_evaluator.evaluate_manifest(m_hide, root=fix_root, authority=auth)

        m_uncond = json.loads(json.dumps(manifest_ok))
        m_uncond["claims"][1]["unconditional"] = True
        rep_uncond = public_claim_evaluator.evaluate_manifest(m_uncond, root=fix_root, authority=auth)

        s8 = (
            (not rep_hide["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_HIDDEN_EXCLUSION for f in rep_hide["findings"])
            and (not rep_uncond["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_UNCONDITIONAL_WITH_EXCLUSIONS for f in rep_uncond["findings"])
        )
        scenarios.append({"scenario": "hidden_exclusion_and_unconditional_downgrade_refused", "verdict": "pass" if s8 else "fail"})
        if not s8:
            findings.append("hidden exclusion or unconditional downgrade was not refused")

        # 9. Expiry, moving alias, stale generation, and ContractBasis drift refusal.
        auth_exp = public_claim_evaluator.EvaluationAuthority(
            principal=auth.principal,
            capability=auth.capability,
            as_of_utc=dt.datetime(2027, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc),
            expected_contract_basis_digest=basis,
            active_generations=auth.active_generations,
        )
        rep_exp = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth_exp)

        b_alias_rel, b_alias_dig = _write_bundle("bundle_alias.json", {**base_slo_bundle, "toolchain": "nightly"})
        m_alias = json.loads(json.dumps(manifest_ok))
        m_alias["claims"] = [{**m_alias["claims"][0], "proofBundlePath": b_alias_rel, "proofBundleDigest": b_alias_dig}]
        rep_alias = public_claim_evaluator.evaluate_manifest(m_alias, root=fix_root, authority=auth)

        auth_stale = public_claim_evaluator.EvaluationAuthority(
            principal=auth.principal,
            capability=auth.capability,
            as_of_utc=ts_now,
            expected_contract_basis_digest=basis,
            active_generations={"model": "gen:model:v2", "ontology": "gen:fss1:v1"},
        )
        rep_stale = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth_stale)

        auth_drift = public_claim_evaluator.EvaluationAuthority(
            principal=auth.principal,
            capability=auth.capability,
            as_of_utc=ts_now,
            expected_contract_basis_digest=sha256_bytes(b"contract_basis:drifted"),
            active_generations=auth.active_generations,
        )
        rep_drift = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth_drift)

        s9 = (
            (not rep_exp["ok"])
            and all(c["state"] == "expired" for c in rep_exp["claims"])
            and (not rep_alias["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_MOVING_ALIAS for f in rep_alias["findings"])
            and (not rep_stale["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_STALE_GENERATION for f in rep_stale["findings"])
            and (not rep_drift["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_CONTRACT_BASIS_DRIFT for f in rep_drift["findings"])
        )
        scenarios.append({"scenario": "expiry_moving_alias_stale_generation_and_basis_drift_refused", "verdict": "pass" if s9 else "fail"})
        if not s9:
            findings.append("expiry, moving alias, stale generation, or ContractBasis drift was not refused")

        # 10. Tampered proof bundle, tampered artifact, missing bundle, and tampered persisted eval bundle fail closed.
        tampered_bundle_path = fix_root / b_clean_rel
        orig_bundle_bytes = tampered_bundle_path.read_bytes()
        tampered_doc = json.loads(orig_bundle_bytes.decode("utf-8"))
        tampered_doc["measuredScope"]["targets"] = ["x86_64-unknown-linux-gnu", "tampered-target"]
        tampered_bundle_path.write_bytes(canonical_json_bytes(tampered_doc))
        rep_tb = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth)
        tampered_bundle_path.write_bytes(orig_bundle_bytes)

        meas_path.write_bytes(b'{"tampered":true}\n')
        rep_ta = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth)
        meas_path.write_bytes(meas_bytes)

        m_miss = json.loads(json.dumps(manifest_ok))
        m_miss["claims"] = [{**m_miss["claims"][0], "proofBundlePath": "qualification-artifacts/rel-inv-009/nonexistent.json"}]
        rep_miss = public_claim_evaluator.evaluate_manifest(m_miss, root=fix_root, authority=auth)

        tampered_eval_dir = work_dir / "tampered-eval-bundle"
        public_claim_evaluator.write_evaluation_bundle(tampered_eval_dir, rep_ok)
        eval_file = tampered_eval_dir / "public_claim_evaluation.json"
        eval_doc = json.loads(eval_file.read_text(encoding="utf-8"))
        eval_doc["state"] = "qualified"
        eval_file.write_text(json.dumps(eval_doc, sort_keys=True), encoding="utf-8")
        ver_tampered = public_claim_evaluator.verify_evaluation_bundle(tampered_eval_dir)

        s10 = (
            (not rep_tb["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_EVIDENCE_DIGEST_MISMATCH for f in rep_tb["findings"])
            and (not rep_ta["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_EVIDENCE_DIGEST_MISMATCH for f in rep_ta["findings"])
            and (not rep_miss["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_EVIDENCE_MISSING for f in rep_miss["findings"])
            and (not ver_tampered["ok"])
            and ver_tampered["state"] == "verification_failed"
        )
        scenarios.append({"scenario": "tampered_bundle_artifact_missing_and_persisted_eval_refused", "verdict": "pass" if s10 else "fail"})
        if not s10:
            findings.append("tampered or missing proof bundle/artifact was not refused")

        # 11. Cancellation boundary & secret-leak persistence refusal.
        auth_cancel = public_claim_evaluator.EvaluationAuthority(
            principal=auth.principal,
            capability=auth.capability,
            as_of_utc=ts_now,
            expected_contract_basis_digest=basis,
            active_generations=auth.active_generations,
            cancel_at_step="check_exclusions",
        )
        rep_cancel = public_claim_evaluator.evaluate_manifest(manifest_ok, root=fix_root, authority=auth_cancel)

        m_secret = json.loads(json.dumps(manifest_ok))
        m_secret["claims"][0]["statement"] = "rtsp://admin:supersecret@192.168.1.50/stream1"
        rep_secret = public_claim_evaluator.evaluate_manifest(m_secret, root=fix_root, authority=auth)
        secret_write_blocked = False
        try:
            public_claim_evaluator.write_evaluation_bundle(
                work_dir / "secret-bundle-refused",
                {"schema": public_claim_evaluator.EVALUATION_SCHEMA, "leak": "rtsp://admin:supersecret@192.168.1.50/stream1"},
            )
        except ValueError:
            secret_write_blocked = True

        s11 = (
            (not rep_cancel["ok"])
            and rep_cancel["state"] == "cancelled"
            and (not rep_secret["ok"])
            and any(f["error_id"] == public_claim_evaluator.ERR_SECRET_LEAK for f in rep_secret["findings"])
            and secret_write_blocked
            and not (work_dir / "secret-bundle-refused" / "public_claim_evaluation.json").exists()
        )
        scenarios.append({"scenario": "cancellation_and_secret_leak_safety", "verdict": "pass" if s11 else "fail"})
        if not s11:
            findings.append("cancellation or secret-leak refusal check failed")
    else:
        for sc in (
            "positive_receipt_backed_claims_and_four_surface_parity",
            "workflow_badge_and_prohibited_promotion_refused",
            "dirty_checkout_and_nonpassing_receipt_refused",
            "scope_widening_and_wildcard_refused",
            "hidden_exclusion_and_unconditional_downgrade_refused",
            "expiry_moving_alias_stale_generation_and_basis_drift_refused",
            "tampered_bundle_artifact_missing_and_persisted_eval_refused",
            "cancellation_and_secret_leak_safety",
        ):
            scenarios.append({"scenario": sc, "verdict": "fail"})

    # 12. Repository claim enforcement entrypoints exist and qualify.sh binds claim_proof_bundle_checker.
    entrypoints_ok = True
    for rel in (
        "scripts/public_claim_evaluator.py",
        "scripts/claim_proof_bundle_checker.py",
        "scripts/evidence_label_validator.py",
        "scripts/qualification_receipt.py",
        "scripts/qualify.sh",
    ):
        if not (repo_root / rel).is_file():
            entrypoints_ok = False
            findings.append(f"missing claim-enforcement script: {rel}")
    qual_sh = repo_root / "scripts" / "qualify.sh"
    if qual_sh.is_file() and "claim_proof_bundle_checker.py" not in qual_sh.read_text(encoding="utf-8"):
        entrypoints_ok = False
        findings.append("scripts/qualify.sh must invoke claim_proof_bundle_checker.py")
    scenarios.append({"scenario": "repo_claim_enforcement_entrypoints_present", "verdict": "pass" if entrypoints_ok else "fail"})

    verdict = "passed" if not findings else "failed"
    receipt: dict[str, Any] = {
        "schema": SCHEMA,
        "invariantId": "REL-INV-009",
        "invariantTitle": "claims come from receipts",
        "beadId": "fss-x4a.29.16.9",
        "verdict": verdict,
        "ok": not findings,
        "normativeSource": doc_check,
        "localQualificationTomlSha256": toml_sha,
        "readmeSha256": readme_sha,
        "scenarioCount": len(scenarios),
        "scenariosPassed": sum(1 for s in scenarios if s["verdict"] == "pass"),
        "scenarios": scenarios,
        "findings": findings,
        "excludedDimensions": [
            "live_external_github_badge_rendering_and_hosted_release_notes_publication",
        ],
        "recoveryGuidance": (
            "REL-INV-009 verified: public claims, badges, and status matrices derive strictly from retained proof bundles and receipts; workflow badges and unbacked promotions fail closed"
            if not findings
            else "remove workflow/unbacked readiness badges and ensure every promoted claim binds a verified non-expired proof bundle and passing qualification receipt"
        ),
    }
    receipt["proofDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = work_dir / "rel_inv_009_proof.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    receipt["receiptPath"] = str(receipt_path)
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS release constitution invariant conformance checker")
    sub = parser.add_subparsers(dest="cmd", required=True)

    dispatch = {
        "check-rel-inv-001": (check_rel_inv_001, "rel-inv-001-"),
        "check-rel-inv-002": (check_rel_inv_002, "rel-inv-002-"),
        "check-rel-inv-003": (check_rel_inv_003, "rel-inv-003-"),
        "check-rel-inv-004": (check_rel_inv_004, "rel-inv-004-"),
        "check-rel-inv-005": (check_rel_inv_005, "rel-inv-005-"),
        "check-rel-inv-006": (check_rel_inv_006, "rel-inv-006-"),
        "check-rel-inv-007": (check_rel_inv_007, "rel-inv-007-"),
        "check-rel-inv-008": (check_rel_inv_008, "rel-inv-008-"),
        "check-rel-inv-009": (check_rel_inv_009, "rel-inv-009-"),
        "check-rel-inv-010": (check_rel_inv_010, "rel-inv-010-"),
    }
    for cmd_name in dispatch:
        p = sub.add_parser(cmd_name)
        p.add_argument("--repo-root", type=Path, default=REPO_ROOT)
        p.add_argument("--work-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    fn, prefix = dispatch[args.cmd]
    if args.work_dir is not None:
        res = fn(args.repo_root, args.work_dir)
    else:
        with tempfile.TemporaryDirectory(prefix=prefix) as td:
            res = fn(args.repo_root, Path(td))
    print(json.dumps(res, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
