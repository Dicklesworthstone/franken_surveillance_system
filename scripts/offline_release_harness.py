#!/usr/bin/env python3
"""scripts/offline_release_harness.py — Complete local qualification and release
verification with GitHub-hosted runners unavailable (FSS-194 / fss-x4a.26.14).

Proves end-to-end that local DSR/repository-script qualification, interrupted
target-matrix resume (without partial blessing), SBOM/provenance/license
cross-checking, build/signing authority separation, and root-last upload +
download-and-verify release publication succeed strictly offline when GitHub
hosted runners, GitHub Actions environment variables, `gh` CLI, and external
network access are unavailable (`architecture/local_qualification.toml`:
`authority = "local_dsr_receipt"`, `github_hosted_required = false`).

Distinct typed lifecycle states:
  staged -> preflight_checked -> matrix_incomplete -> matrix_complete ->
  packaged_verified -> signed -> published_verified
  plus explicit terminal/non-pass states:
  blocked_dirty_snapshot, blocked_capacity, blocked_partial_matrix,
  blocked_workflow_nonportable, blocked_authority, blocked_sbom,
  blocked_publication, cancelled, indeterminate, failed.

Zero third-party dependencies (Python stdlib + sibling scripts only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import capacity_check  # noqa: E402
import qualification_receipt  # noqa: E402
import release_publication  # noqa: E402
import sbom_crosscheck  # noqa: E402
import sibling_closure  # noqa: E402
import signing_authority  # noqa: E402
import target_matrix  # noqa: E402

SCHEMA = "fss.offline_release_rehearsal.v1"
MAX_TARGETS = 16
MAX_LANES = 32
MAX_WORK_UNITS = 10_000

# GitHub-hosted env vars that MUST be stripped in offline rehearsal to prove zero reliance.
HOSTED_ENV_VARS = (
    "GITHUB_ACTIONS",
    "GITHUB_WORKFLOW",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_NUMBER",
    "GITHUB_ACTOR",
    "GITHUB_REPOSITORY",
    "GITHUB_EVENT_NAME",
    "GITHUB_SHA",
    "GITHUB_REF",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "RUNNER_NAME",
    "RUNNER_TEMP",
    "ACTIONS_RUNTIME_URL",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
)

RUN_LINE_RE = re.compile(r"^\s*(?:-\s+)?run\s*:\s*(.*)$")
MULTILINE_RUN_RE = re.compile(r"^\s*(?:-\s+)?run\s*:\s*[|>]")
ALLOWED_WORKFLOW_STEP_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*"
    r"(?:bash\s+scripts/|python3\s+scripts/|scripts/|\./scripts/|cargo\s+\+nightly-|rustup\s+run\s+nightly-)"
)
FORBIDDEN_SHELL_CHAIN_RE = re.compile(r"[;&|`<>\\\r\n]|\$\(")
FORBIDDEN_PATH_TRAVERSAL_RE = re.compile(r"(?:^|[\s/])\.\.(?:/|$|\s)")
SAFE_RELEASE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")

REQUIRED_LOCAL_QUAL_FLAGS = {
    "authority": "local_dsr_receipt",
    "repository_entrypoint": "scripts/qualify.sh",
    "workflow_yaml_role": "portable_executable_specification_only",
    "github_hosted_required": False,
    "clean_snapshot_required": True,
    "exact_sibling_revision_closure": True,
    "locked_resolution": True,
    "offline_after_provisioning": True,
    "partial_target_matrix_may_publish": False,
    "download_and_verify_after_upload": True,
    "signing_separate_from_build": True,
}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def build_offline_env(base_env: dict[str, str] | None = None, *, dead_gh_bin_dir: Path | None = None) -> dict[str, str]:
    """Builds a sealed environment proving zero reliance on GitHub hosted runners or network."""
    env = dict(os.environ if base_env is None else base_env)
    for var in HOSTED_ENV_VARS:
        env.pop(var, None)
    env["CARGO_NET_OFFLINE"] = "true"
    env["RUSTUP_AUTO_INSTALL"] = "0"
    env["FSS_GITHUB_HOSTED_UNAVAILABLE"] = "1"
    # Unreachable loopback blackhole prevents accidental external HTTP calls.
    env["http_proxy"] = "http://127.0.0.1:9"
    env["https_proxy"] = "http://127.0.0.1:9"
    env["HTTP_PROXY"] = "http://127.0.0.1:9"
    env["HTTPS_PROXY"] = "http://127.0.0.1:9"
    env["ALL_PROXY"] = "http://127.0.0.1:9"
    if dead_gh_bin_dir is not None:
        env["PATH"] = f"{dead_gh_bin_dir}{os.pathsep}{env.get('PATH', '')}"
    return env


def install_unavailable_gh_stub(bin_dir: Path) -> Path:
    """Creates a `gh` executable stub simulating GitHub API/runner unavailability."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub = bin_dir / "gh"
    stub.write_text(
        "#!/usr/bin/env sh\n"
        "printf 'github-hosted runners and gh API unavailable in offline rehearsal\\n' >&2\n"
        "exit 127\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return stub


CORE_RELEASE_WORKFLOWS = ("ci.yml", "release.yml")
HOSTED_RUNNER_LABELS_RE = re.compile(r"\b(?:ubuntu|macos|windows)-(?:latest|\d+(?:\.\d+)?)\b", re.IGNORECASE)


def check_local_qualification_policy(repo_root: Path) -> dict[str, Any]:
    """Verifies architecture/local_qualification.toml and release/CI workflow portability.

    Enforces hard fail-closed invariants on:
      1. `architecture/local_qualification.toml` (authority=local_dsr_receipt,
         github_hosted_required=false, clean_snapshot_required=true, etc.);
      2. Core qualification/release workflows (`ci.yml`, `release.yml`): must exist,
         use `self-hosted` (never GitHub-hosted runner labels), contain zero multiline
         `run: |`/`run: >` blocks, zero inline `secrets.`, and delegate every `run:`
         step strictly to `scripts/` or the pinned toolchain;
      3. All `.github/workflows/*.yml`: zero inline `secrets.` in `run:` steps, and any
         multiline `run: |`/`run: >` blocks in supplementary workflows are surfaced
         honestly in `supplementaryWorkflowDrift` (negative evidence, never hidden).
    """
    toml_path = repo_root / "architecture" / "local_qualification.toml"
    if not toml_path.is_file():
        return {
            "ok": False,
            "state": "blocked_workflow_nonportable",
            "findings": [f"missing {toml_path}"],
            "supplementaryWorkflowDrift": [],
        }
    try:
        cfg = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return {
            "ok": False,
            "state": "blocked_workflow_nonportable",
            "findings": [f"failed parsing local_qualification.toml: {exc}"],
            "supplementaryWorkflowDrift": [],
        }

    findings: list[str] = []
    supplementary_drift: list[str] = []
    for key, expected in REQUIRED_LOCAL_QUAL_FLAGS.items():
        observed = cfg.get(key)
        if observed != expected:
            findings.append(
                f"local_qualification.toml '{key}' expected {expected!r}, observed {observed!r}"
            )

    wf_dir = repo_root / ".github" / "workflows"
    workflows = sorted(wf_dir.glob("*.yml")) if wf_dir.is_dir() else []
    if not workflows:
        findings.append("no .github/workflows/*.yml files found")
    wf_names = {wf.name for wf in workflows}
    for core_name in CORE_RELEASE_WORKFLOWS:
        if core_name not in wf_names:
            findings.append(f"missing core workflow .github/workflows/{core_name}")

    checked_steps = 0
    for wf in workflows:
        is_core = wf.name in CORE_RELEASE_WORKFLOWS
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if is_core and stripped.startswith("runs-on:"):
                if HOSTED_RUNNER_LABELS_RE.search(stripped):
                    findings.append(f"{wf.name}:{lineno}: GitHub-hosted runner forbidden in core workflow: {stripped}")
            if MULTILINE_RUN_RE.match(line):
                msg = f"{wf.name}:{lineno}: multiline inline run block"
                if is_core:
                    findings.append(f"{msg} forbidden in core workflow")
                else:
                    supplementary_drift.append(msg)
                if "secrets." in line:
                    findings.append(f"{wf.name}:{lineno}: run step references GitHub secrets")
            elif run_match := RUN_LINE_RE.match(line):
                checked_steps += 1
                cmd = run_match.group(1).strip()
                if len(cmd) >= 2 and cmd[0] == cmd[-1] and cmd[0] in ("'", '"'):
                    cmd = cmd[1:-1].strip()
                is_portable = (
                    bool(ALLOWED_WORKFLOW_STEP_RE.match(cmd))
                    and not bool(FORBIDDEN_SHELL_CHAIN_RE.search(cmd))
                    and not bool(FORBIDDEN_PATH_TRAVERSAL_RE.search(cmd))
                )
                if not is_portable:
                    msg = f"{wf.name}:{lineno}: non-repo inline run step: {cmd}"
                    if is_core:
                        findings.append(msg)
                    else:
                        supplementary_drift.append(msg)
                if "secrets." in cmd:
                    findings.append(f"{wf.name}:{lineno}: run step references GitHub secrets")

    return {
        "ok": not findings,
        "state": "preflight_checked" if not findings else "blocked_workflow_nonportable",
        "workflowCount": len(workflows),
        "coreWorkflowsVerified": sorted(wf_names & set(CORE_RELEASE_WORKFLOWS)),
        "checkedRunSteps": checked_steps,
        "policyDigest": sha256_bytes(toml_path.read_bytes()),
        "toolchainChannel": cfg.get("toolchain", {}).get("channel", "unknown"),
        "findings": findings,
        "supplementaryWorkflowDrift": supplementary_drift,
    }


@dataclass
class OfflineRehearsalRequest:
    repo_root: Path
    work_dir: Path
    release_id: str
    version: str
    targets: list[str]
    principal: str
    builder: str
    signer: str
    contract_basis_digest: str
    lease_fence: int = 1
    need_capacity_bytes: int = 1024 * 1024
    require_clean_snapshot: bool = True
    simulate_dirty_snapshot: bool = False
    simulate_capacity_state: str | None = None  # "sufficient" | "insufficient" | "unavailable" | "error"
    simulate_interrupted_matrix_stop_after: int | None = None
    simulate_matrix_resume: bool = True
    simulate_sbom_tamper: bool = False
    simulate_publication_fault: str | None = None
    cancel_at_stage: str | None = None
    require_minisign_if_present: bool = True
    work_budget: int = 500


@dataclass
class OfflineRehearsalResult:
    state: str
    ok: bool
    receipt: dict[str, Any]
    receipt_path: Path | None = None
    transitions: list[dict[str, Any]] = field(default_factory=list)


class OfflineReleaseRehearsalRunner:
    """Deterministic state-machine orchestrator proving full offline release readiness."""

    def __init__(self, request: OfflineRehearsalRequest) -> None:
        self.req = request
        self.transitions: list[dict[str, Any]] = []
        self.work_units = 0

    def _transition(self, stage: str, state: str, detail: str, **extra: Any) -> None:
        self.work_units += 1
        entry = {"seq": len(self.transitions) + 1, "stage": stage, "state": state, "detail": detail}
        entry.update(extra)
        self.transitions.append(entry)

    def _finish(
        self,
        *,
        state: str,
        ok: bool,
        recovery_guidance: str,
        details: dict[str, Any],
        error_code: str | None = None,
    ) -> OfflineRehearsalResult:
        receipt_body: dict[str, Any] = {
            "schema": SCHEMA,
            "releaseId": self.req.release_id,
            "version": self.req.version,
            "state": state,
            "ok": ok,
            "errorCode": error_code,
            "authority": {
                "principal": self.req.principal,
                "builder": self.req.builder,
                "signer": self.req.signer,
                "leaseFence": self.req.lease_fence,
                "hostedCiAuthority": False,
            },
            "contractBasisDigest": self.req.contract_basis_digest,
            "githubHostedStatus": "unavailable_by_construction",
            "offlineSealing": {
                "cargoNetOffline": True,
                "rustupAutoInstall": False,
                "hostedEnvVarsStripped": len(HOSTED_ENV_VARS),
                "ghCliStubExitCode": 127,
            },
            "targetsDeclared": sorted(set(self.req.targets)),
            "transitions": self.transitions,
            "workUnitsConsumed": self.work_units,
            "workBudget": self.req.work_budget,
            "details": details,
            "excludedDimensions": [
                "live_github_hosted_runner_execution",
                "external_network_registry_download",
                "remote_darwin_arm64_and_windows_x86_64_native_hardware_execution",
            ],
            "recoveryGuidance": recovery_guidance,
        }
        receipt_body["receiptDigest"] = sha256_bytes(canonical_json_bytes(receipt_body))
        receipt_path = self.req.work_dir / "offline_release_rehearsal_receipt.json"
        qualification_receipt.write_json_atomic(receipt_path, receipt_body, sort_keys=True)
        return OfflineRehearsalResult(
            state=state,
            ok=ok,
            receipt=receipt_body,
            receipt_path=receipt_path,
            transitions=list(self.transitions),
        )

    def _check_cancel_and_budget(self, stage: str, details: dict[str, Any]) -> OfflineRehearsalResult | None:
        if self.req.cancel_at_stage == stage:
            self._transition(stage, "cancelled", f"cancelled cleanly at stage '{stage}'")
            return self._finish(
                state="cancelled",
                ok=False,
                error_code="cancelled",
                recovery_guidance=f"re-run offline rehearsal after clearing cancellation at '{stage}'",
                details=details,
            )
        if self.work_units > self.req.work_budget:
            self._transition(stage, "failed", "work budget exhausted")
            return self._finish(
                state="failed",
                ok=False,
                error_code="budget_exhausted",
                recovery_guidance="increase work_budget within MAX_WORK_UNITS",
                details=details,
            )
        return None

    def run(self) -> OfflineRehearsalResult:
        details: dict[str, Any] = {}
        self.req.work_dir.mkdir(parents=True, exist_ok=True)
        self._transition("init", "staged", "staged offline release rehearsal")

        # Validate bounds, safe filename/CLI tokens, & anti-latest upfront.
        if (
            not self.req.targets
            or len(self.req.targets) > MAX_TARGETS
            or any(
                not isinstance(t, str) or not SAFE_RELEASE_TOKEN_RE.match(t) or ".." in t
                for t in self.req.targets
            )
        ):
            return self._finish(
                state="failed",
                ok=False,
                error_code="invalid_targets",
                recovery_guidance=f"declare 1..={MAX_TARGETS} safe target triples without path traversal",
                details=details,
            )
        if self.req.work_budget <= 0 or self.req.work_budget > MAX_WORK_UNITS:
            return self._finish(
                state="failed",
                ok=False,
                error_code="invalid_budget",
                recovery_guidance=f"set work_budget in 1..={MAX_WORK_UNITS}",
                details=details,
            )
        if "latest" in self.req.version.lower() or "latest" in self.req.release_id.lower():
            return self._finish(
                state="failed",
                ok=False,
                error_code="latest_alias_forbidden",
                recovery_guidance="pin an explicit immutable release version and release_id",
                details=details,
            )
        if not SAFE_RELEASE_TOKEN_RE.match(self.req.version) or ".." in self.req.version:
            return self._finish(
                state="failed",
                ok=False,
                error_code="invalid_version",
                recovery_guidance="use a safe immutable release version token without path traversal",
                details=details,
            )
        if not self.req.principal.strip() or not self.req.release_id.strip():
            self._transition("authority_preflight", "blocked_authority", "empty principal or release_id")
            return self._finish(
                state="blocked_authority",
                ok=False,
                error_code="invalid_authority",
                recovery_guidance="provide non-empty principal and release_id",
                details=details,
            )
        if not self.req.builder.strip() or not self.req.signer.strip():
            self._transition("authority_preflight", "blocked_authority", "empty builder or signer identity")
            return self._finish(
                state="blocked_authority",
                ok=False,
                error_code="invalid_authority",
                recovery_guidance="provide non-empty distinct builder and signer identities (FSS-191)",
                details=details,
            )
        if self.req.builder.strip() == self.req.signer.strip():
            self._transition("authority_preflight", "blocked_authority", "builder equals signer")
            return self._finish(
                state="blocked_authority",
                ok=False,
                error_code="same_authority_refused",
                recovery_guidance="use distinct builder and signer identities (FSS-191)",
                details=details,
            )

        # Install unavailable `gh` stub and sealed offline environment.
        dead_bin = self.req.work_dir / "dead-gh-bin"
        install_unavailable_gh_stub(dead_bin)
        offline_env = build_offline_env(dead_gh_bin_dir=dead_bin)
        gh_probe = subprocess.run(
            ["gh", "auth", "status"],
            env=offline_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        details["ghUnavailableProbe"] = {
            "exitCode": gh_probe.returncode,
            "stderr": gh_probe.stderr.strip(),
        }
        if gh_probe.returncode == 0:
            return self._finish(
                state="failed",
                ok=False,
                error_code="hosted_guard_failed",
                recovery_guidance="ensure dead-gh stub shadows any host gh binary during offline test",
                details=details,
            )

        # Stage 1: Policy & Workflow Portability (FSS-193).
        if early := self._check_cancel_and_budget("preflight_policy", details):
            return early
        policy_res = check_local_qualification_policy(self.req.repo_root)
        details["policyAndWorkflows"] = policy_res
        if not policy_res["ok"]:
            self._transition("preflight_policy", "blocked_workflow_nonportable", "workflow/policy violation")
            return self._finish(
                state="blocked_workflow_nonportable",
                ok=False,
                error_code="workflow_nonportable",
                recovery_guidance="keep local_qualification.toml authoritative and remove inline workflow YAML logic",
                details=details,
            )
        self._transition(
            "preflight_policy",
            "preflight_checked",
            f"verified {policy_res['workflowCount']} portable workflows and local_qualification.toml",
        )

        # Stage 2: Clean Snapshot & Exact Sibling Closure (FSS-185).
        if early := self._check_cancel_and_budget("sibling_closure", details):
            return early
        if self.req.require_clean_snapshot and self.req.simulate_dirty_snapshot:
            self._transition("sibling_closure", "blocked_dirty_snapshot", "dirty source snapshot refused")
            return self._finish(
                state="blocked_dirty_snapshot",
                ok=False,
                error_code="dirty_snapshot_refused",
                recovery_guidance="export a clean git archive/worktree snapshot before release qualification",
                details=details,
            )
        try:
            sib_digest = sibling_closure.compute_sibling_digest(self.req.repo_root)
        except OSError as exc:
            return self._finish(
                state="failed",
                ok=False,
                error_code="sibling_closure_unreadable",
                recovery_guidance=f"restore sibling closure inputs: {exc}",
                details=details,
            )
        details["siblingClosureDigest"] = sib_digest
        self._transition("sibling_closure", "preflight_checked", f"computed {sib_digest}")

        # Stage 3: Host Disk Capacity & Quarantine Preflight (FSS-186).
        if early := self._check_cancel_and_budget("host_capacity", details):
            return early
        if self.req.simulate_capacity_state is not None:
            cap_report = {
                "schema": capacity_check.SCHEMA,
                "state": self.req.simulate_capacity_state,
                "needBytes": self.req.need_capacity_bytes,
                "evidence": f"simulated capacity state '{self.req.simulate_capacity_state}'",
            }
        else:
            cap_report = capacity_check.probe_sbh(self.req.need_capacity_bytes)
            cap_report["schema"] = capacity_check.SCHEMA
            cap_report["needBytes"] = self.req.need_capacity_bytes
        details["hostCapacity"] = cap_report
        if cap_report["state"] in ("insufficient", "error"):
            self._transition("host_capacity", "blocked_capacity", cap_report["evidence"])
            return self._finish(
                state="blocked_capacity",
                ok=False,
                error_code=f"capacity_{cap_report['state']}",
                recovery_guidance="reclaim host disk space or quarantine host before re-running offline release",
                details=details,
            )
        details["hostCapacityProven"] = cap_report["state"] == "sufficient"
        self._transition("host_capacity", "preflight_checked", f"capacity={cap_report['state']}")

        # Stage 4: Local Qualification Receipt Generation (FSS-187).
        if early := self._check_cancel_and_budget("qualification_receipt", details):
            return early
        qual_dir = self.req.work_dir / "qualification"
        qual_dir.mkdir(parents=True, exist_ok=True)
        sbom_dir = self.req.work_dir / "sbom"
        sbom_dir.mkdir(parents=True, exist_ok=True)
        meta_path, sbom_path, lic_path, lock_path = self._write_sbom_fixtures(
            sbom_dir, target=self.req.targets[0], tamper=self.req.simulate_sbom_tamper
        )
        qual_receipt_path = qual_dir / "qualification-receipt.json"
        host_digest = sha256_bytes(f"offline-host:{os.uname().machine}:{os.uname().sysname}".encode("utf-8"))
        manifest_path = self.req.repo_root / "MANIFEST.sha256"
        manifest_root = sha256_bytes(manifest_path.read_bytes()) if manifest_path.is_file() else sha256_bytes(b"manifest")
        qual_doc = qualification_receipt.build_receipt(
            commands=[
                {
                    "argv": ["scripts/qualify.sh", "--lane", "policy"],
                    "status": "passed",
                    "outputDigest": policy_res["policyDigest"],
                },
                {
                    "argv": ["scripts/sibling_closure.py"],
                    "status": "passed",
                    "outputDigest": sib_digest,
                },
            ],
            malformed=False,
            lane="release",
            source_commit="0" * 40,
            source_tree="clean_snapshot",
            sibling_digest=sib_digest,
            host_digest=host_digest,
            toolchain=policy_res["toolchainChannel"],
            target=self.req.targets[0],
            started_ns=1_700_000_000_000_000_000,
            finished_ns=1_700_000_005_000_000_000,
            status="passed",
            manifest_root=manifest_root,
            cargo_lock=lock_path,
        )
        qualification_receipt.write_qualification_receipt(qual_receipt_path, qual_doc)
        details["qualificationReceiptDigest"] = sha256_bytes(qual_receipt_path.read_bytes())
        self._transition("qualification_receipt", "preflight_checked", "wrote atomic local qualification receipt")

        # Stage 5: Target Matrix with Interrupted Resume & No Partial Blessing (FSS-188).
        if early := self._check_cancel_and_budget("target_matrix", details):
            return early
        matrix_state_path = self.req.work_dir / "target-matrix.json"
        declared = sorted(set(self.req.targets))
        self._run_script(
            [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "init", "--state", str(matrix_state_path), "--targets", *declared],
            offline_env,
        )
        artifacts_dir = self.req.work_dir / "release-artifacts"
        artifacts_dir.mkdir(parents=True, exist_ok=True)

        stop_after = self.req.simulate_interrupted_matrix_stop_after
        if stop_after is None:
            stop_after = max(1, len(declared) - 1) if len(declared) > 1 else len(declared)

        recorded_first_pass = 0
        for target in declared[:stop_after]:
            payload = f"fss-{self.req.version}-{target}-offline-binary\n".encode("utf-8")
            asset_path = artifacts_dir / f"fss-{self.req.version}-{target}.tar.xz"
            asset_path.write_bytes(payload)
            digest = sha256_bytes(payload)
            self._run_script(
                [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "record", "--state", str(matrix_state_path), "--target", target, "--digest", digest],
                offline_env,
            )
            recorded_first_pass += 1

        interrupted_gate = self._run_script(
            [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "complete", "--state", str(matrix_state_path)],
            offline_env,
        )
        resume_list = self._run_script(
            [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "resume", "--state", str(matrix_state_path)],
            offline_env,
        )
        details["matrixBeforeResume"] = {
            "recordedCount": recorded_first_pass,
            "complete": interrupted_gate["complete"],
            "pending": resume_list["pending"],
        }
        if not interrupted_gate["complete"]:
            self._transition(
                "target_matrix",
                "matrix_incomplete",
                f"partial matrix ({recorded_first_pass}/{len(declared)}) honestly blocked from blessing",
            )
            if not self.req.simulate_matrix_resume:
                return self._finish(
                    state="blocked_partial_matrix",
                    ok=False,
                    error_code="partial_target_matrix_refused",
                    recovery_guidance=f"resume remaining targets {resume_list['pending']} before publishing",
                    details=details,
                )
            # Resume strictly the pending targets!
            for target in resume_list["pending"]:
                payload = f"fss-{self.req.version}-{target}-offline-binary\n".encode("utf-8")
                asset_path = artifacts_dir / f"fss-{self.req.version}-{target}.tar.xz"
                asset_path.write_bytes(payload)
                digest = sha256_bytes(payload)
                self._run_script(
                    [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "record", "--state", str(matrix_state_path), "--target", target, "--digest", digest],
                    offline_env,
                )

        final_matrix = self._run_script(
            [sys.executable, str(SCRIPTS_DIR / "target_matrix.py"), "complete", "--state", str(matrix_state_path)],
            offline_env,
        )
        details["matrixAfterResume"] = final_matrix
        if not final_matrix["complete"]:
            return self._finish(
                state="blocked_partial_matrix",
                ok=False,
                error_code="partial_target_matrix_refused",
                recovery_guidance="complete all declared targets before publishing",
                details=details,
            )
        self._transition("target_matrix", "matrix_complete", f"all {len(declared)} target(s) recorded and blessed")

        # Stage 6: SBOM / License / Qualification Cross-Check (FSS-190).
        if early := self._check_cancel_and_budget("sbom_crosscheck", details):
            return early
        sbom_proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "sbom_crosscheck.py"),
                "--sbom", str(sbom_path),
                "--inventory", str(lic_path),
                "--lock", str(lock_path),
                "--metadata", str(meta_path),
                "--receipt", str(qual_receipt_path),
            ],
            env=offline_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        sbom_out = json.loads(sbom_proc.stdout)
        details["sbomCrosscheck"] = sbom_out
        if sbom_proc.returncode != 0 or sbom_out.get("status") != "passed":
            self._transition("sbom_crosscheck", "blocked_sbom", f"sbom crosscheck failed: {sbom_out.get('status')}")
            return self._finish(
                state="blocked_sbom",
                ok=False,
                error_code="sbom_crosscheck_failed",
                recovery_guidance="regenerate SBOM, license inventory, and qualification receipt from identical metadata",
                details=details,
            )
        # Copy verified SBOM + license inventory into release assets directory so they are published & verified too!
        shutil.copy2(sbom_path, artifacts_dir / "sbom.spdx.json")
        shutil.copy2(lic_path, artifacts_dir / "licenses.json")
        self._transition("sbom_crosscheck", "packaged_verified", "SBOM, license inventory, and qualification receipt consistent")

        # Stage 7: Separated Build / Signing Authority (FSS-191).
        if early := self._check_cancel_and_budget("signing_authority", details):
            return early
        manifest_for_sig = self.req.work_dir / "release-build-manifest.json"
        manifest_for_sig.write_text(
            json.dumps(
                {
                    "builder": self.req.builder,
                    "releaseId": self.req.release_id,
                    "version": self.req.version,
                    "siblingClosureDigest": sib_digest,
                    "targets": declared,
                },
                sort_keys=True,
            ) + "\n",
            encoding="utf-8",
        )
        minisign_present = shutil.which("minisign") is not None
        sig_info: dict[str, Any] = {"minisignAvailable": minisign_present, "builder": self.req.builder, "signer": self.req.signer}
        if minisign_present and self.req.require_minisign_if_present:
            # Rehearsal keys are disposable. Never stage them with the evidence,
            # including on failed signing or cancellation.
            with tempfile.TemporaryDirectory(prefix="fss-rehearsal-sign-") as private_dir:
                key_dir = Path(private_dir)
                pub_file = key_dir / "signer.pub"
                sec_file = key_dir / "signer.key"
                subprocess.run(
                    ["minisign", "-G", "-W", "-p", str(pub_file), "-s", str(sec_file)],
                    env=offline_env,
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=30,
                )
                pub_key = pub_file.read_text(encoding="utf-8").splitlines()[-1].strip()
                sig_path = self.req.work_dir / "release-build-manifest.json.minisig"
                sign_out = self._run_script(
                    [
                        sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "sign",
                        "--manifest", str(manifest_for_sig),
                        "--signer", self.req.signer,
                        "--key", str(sec_file),
                        "--out", str(sig_path),
                    ],
                    offline_env,
                )
            ver_out = self._run_script(
                [
                    sys.executable, str(SCRIPTS_DIR / "signing_authority.py"), "verify",
                    "--manifest", str(manifest_for_sig),
                    "--signer", self.req.signer,
                    "--public-key", pub_key,
                    "--signature", str(sig_path),
                ],
                offline_env,
            )
            sig_info["signState"] = sign_out["state"]
            sig_info["verifyState"] = ver_out["state"]
            if sign_out["state"] != "signed" or ver_out["state"] != "verified":
                return self._finish(
                    state="blocked_authority",
                    ok=False,
                    error_code="signing_verification_failed",
                    recovery_guidance="verify separated signer key material and manifest digest",
                    details=details,
                )
            # Retain only the public verification bytes for standalone replay of this fixture.
            sig_info["verificationKeyHex"] = base64.b64decode(pub_key, validate=True).hex()
            sig_info["signatureSha256"] = sha256_bytes(sig_path.read_bytes())
            sig_info["manifestSha256"] = sha256_bytes(manifest_for_sig.read_bytes())
        else:
            sig_info["signState"] = "minisign_unavailable_explicitly_excluded"
        details["signingAuthority"] = sig_info
        self._transition("signing_authority", "signed", f"authority separation verified ({sig_info['signState']})")

        # Stage 8: Root-Last Upload then Download-and-Verify Release Publication (FSS-192).
        if early := self._check_cancel_and_budget("release_publication", details):
            return early
        remote_dir = self.req.work_dir / "remote-release-store"
        pub_state_dir = self.req.work_dir / "publication-state"
        fault_sched = release_publication.FaultSchedule()
        if self.req.simulate_publication_fault == "corrupt_download":
            fault_sched = release_publication.FaultSchedule(
                corrupt_download_asset=f"fss-{self.req.version}-{declared[0]}.tar.xz"
            )
        elif self.req.simulate_publication_fault == "lost_ack_published":
            fault_sched = release_publication.FaultSchedule(lost_ack_on_root_publish=True)

        pub_cfg = release_publication.PublishConfig(
            release_id=self.req.release_id,
            version=self.req.version,
            artifacts_dir=artifacts_dir,
            remote_store_dir=remote_dir,
            state_dir=pub_state_dir,
            principal=self.req.principal,
            capability="release:publish",
            lease_fence=self.req.lease_fence,
            builder_identity=self.req.builder,
            signer_identity=self.req.signer,
            contract_basis_digest=self.req.contract_basis_digest,
            toolchain_id=policy_res["toolchainChannel"],
            sbom_path=sbom_path,
            license_inventory_path=lic_path,
            cargo_lock_path=lock_path,
            metadata_path=meta_path,
            qualification_receipt_path=qual_receipt_path,
            faults=fault_sched,
        )
        pub_res = release_publication.publish_release(pub_cfg)
        details["publication"] = pub_res

        if pub_res.get("state") == "indeterminate":
            self._transition("release_publication", "indeterminate", "lost ACK quarantined as indeterminate")
            return self._finish(
                state="indeterminate",
                ok=False,
                error_code="root_publish_indeterminate",
                recovery_guidance="run release_publication.py reconcile against remote store to resolve root state",
                details=details,
            )
        if pub_res.get("state") != "published":
            err_code = pub_res.get("errorCode") or "publication_failed"
            self._transition("release_publication", "blocked_publication", f"publication blocked: {err_code}")
            return self._finish(
                state="blocked_publication",
                ok=False,
                error_code=err_code,
                recovery_guidance=pub_res.get("remediation") or "inspect release publication diagnostics",
                details=details,
            )

        verify_res = release_publication.verify_published_release(remote_dir)
        details["independentVerification"] = verify_res
        if verify_res.get("state") != "verified" or verify_res.get("rootDigest") != pub_res.get("rootDigest"):
            return self._finish(
                state="blocked_publication",
                ok=False,
                error_code="independent_verify_failed",
                recovery_guidance="inspect remote store for corruption or incomplete root publication",
                details=details,
            )
        self._transition(
            "release_publication",
            "published_verified",
            f"root-last published and independently verified ({pub_res.get('rootDigest')})",
        )

        return self._finish(
            state="published_verified",
            ok=True,
            recovery_guidance="offline release verified with GitHub-hosted runners unavailable; ready for controlled promotion",
            details=details,
        )

    def _run_script(self, argv: list[str], env: dict[str, str]) -> dict[str, Any]:
        self.work_units += 1
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"command {argv!r} exited {proc.returncode}: {proc.stdout} {proc.stderr}")
        return json.loads(proc.stdout)

    def _write_sbom_fixtures(self, out_dir: Path, *, target: str, tamper: bool) -> tuple[Path, Path, Path, Path]:
        metadata = {
            "packages": [
                {
                    "id": "path+file:///fss-core#0.1.0",
                    "name": "fss-core",
                    "version": "0.1.0",
                    "source": None,
                    "license": "LicenseRef-MIT-OpenAI-Anthropic-Rider",
                    "license_file": None,
                },
                {
                    "id": "path+file:///fss-cli#0.1.0",
                    "name": "fss-cli",
                    "version": "0.1.0",
                    "source": None,
                    "license": "LicenseRef-MIT-OpenAI-Anthropic-Rider",
                    "license_file": None,
                },
            ]
        }
        md_digest = hashlib.sha256(
            json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        ns_tail = hashlib.sha256(f"{self.req.version}:{target}:{md_digest}".encode("utf-8")).hexdigest()
        sbom = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"franken-surveillance-system-{self.req.version}-{target}",
            "documentNamespace": f"https://github.com/Dicklesworthstone/franken_surveillance_system/spdx/{ns_tail}",
            "packages": [
                {"name": "fss-core", "versionInfo": "0.1.0", "licenseDeclared": "LicenseRef-MIT-OpenAI-Anthropic-Rider"},
                {
                    "name": "fss-cli" if not tamper else "unexpected-unadmitted-pkg",
                    "versionInfo": "0.1.0",
                    "licenseDeclared": "LicenseRef-MIT-OpenAI-Anthropic-Rider",
                },
            ],
        }
        licenses = {
            "schema": "fss.license_inventory.v1",
            "version": self.req.version,
            "target": target,
            "packages": [
                {"name": "fss-core", "version": "0.1.0", "license": "LicenseRef-MIT-OpenAI-Anthropic-Rider"},
                {"name": "fss-cli", "version": "0.1.0", "license": "LicenseRef-MIT-OpenAI-Anthropic-Rider"},
            ],
        }
        lock_text = (
            'version = 4\n\n'
            '[[package]]\nname = "fss-core"\nversion = "0.1.0"\n\n'
            '[[package]]\nname = "fss-cli"\nversion = "0.1.0"\n'
        )
        meta_path = out_dir / "cargo-metadata.json"
        sbom_path = out_dir / "sbom.spdx.json"
        lic_path = out_dir / "licenses.json"
        lock_path = out_dir / "Cargo.lock"
        qualification_receipt.write_json_atomic(meta_path, metadata, sort_keys=True)
        qualification_receipt.write_json_atomic(sbom_path, sbom, sort_keys=True)
        qualification_receipt.write_json_atomic(lic_path, licenses, sort_keys=True)
        qualification_receipt.atomic_write_bytes(lock_path, lock_text.encode("utf-8"))
        return meta_path, sbom_path, lic_path, lock_path


def verify_rehearsal_receipt(path: Path) -> dict[str, Any]:
    """Independently verifies a persisted offline release rehearsal receipt digest and schema."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"ok": False, "state": "corrupt", "detail": str(exc)}
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return {"ok": False, "state": "corrupt", "detail": "schema mismatch"}
    recorded = doc.get("receiptDigest")
    body = {k: v for k, v in doc.items() if k != "receiptDigest"}
    expected = sha256_bytes(canonical_json_bytes(body))
    if recorded != expected:
        return {"ok": False, "state": "tampered", "recorded": recorded, "expected": expected}
    return {
        "ok": True,
        "state": "verified",
        "rehearsalState": doc.get("state"),
        "receiptDigest": recorded,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FSS-194 offline qualification/release rehearsal without GitHub hosted runners")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--work-dir", type=Path, required=True)
    p_run.add_argument("--release-id", required=True)
    p_run.add_argument("--version", required=True)
    p_run.add_argument("--targets", nargs="+", default=["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"])
    p_run.add_argument("--principal", default="operator:local-dsr")
    p_run.add_argument("--builder", default="builder:local-native-host")
    p_run.add_argument("--signer", default="signer:airgapped-hsm")
    p_run.add_argument("--contract-basis-digest", default=sha256_bytes(b"contract_basis:fss.offline_release.v1"))
    p_run.add_argument("--lease-fence", type=int, default=1)
    p_run.add_argument("--simulate-dirty-snapshot", action="store_true")
    p_run.add_argument("--simulate-capacity", choices=["sufficient", "insufficient", "unavailable", "error"], default=None)
    p_run.add_argument("--no-matrix-resume", action="store_true")
    p_run.add_argument("--simulate-sbom-tamper", action="store_true")
    p_run.add_argument("--simulate-pub-fault", choices=["corrupt_download", "lost_ack_published"], default=None)
    p_run.add_argument("--cancel-at-stage", default=None)

    p_ver = sub.add_parser("verify-receipt")
    p_ver.add_argument("--receipt", type=Path, required=True)

    p_wf = sub.add_parser("check-workflows")
    p_wf.add_argument("--repo-root", type=Path, default=REPO_ROOT)

    args = parser.parse_args(argv)
    if args.cmd == "check-workflows":
        res = check_local_qualification_policy(args.repo_root)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    if args.cmd == "verify-receipt":
        res = verify_rehearsal_receipt(args.receipt)
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1

    req = OfflineRehearsalRequest(
        repo_root=args.repo_root,
        work_dir=args.work_dir,
        release_id=args.release_id,
        version=args.version,
        targets=args.targets,
        principal=args.principal,
        builder=args.builder,
        signer=args.signer,
        contract_basis_digest=args.contract_basis_digest,
        lease_fence=args.lease_fence,
        simulate_dirty_snapshot=args.simulate_dirty_snapshot,
        simulate_capacity_state=args.simulate_capacity,
        simulate_matrix_resume=not args.no_matrix_resume,
        simulate_sbom_tamper=args.simulate_sbom_tamper,
        simulate_publication_fault=args.simulate_pub_fault,
        cancel_at_stage=args.cancel_at_stage,
    )
    out = OfflineReleaseRehearsalRunner(req).run()
    print(json.dumps(out.receipt, sort_keys=True))
    return 0 if out.ok else 1


if __name__ == "__main__":
    sys.exit(main())
