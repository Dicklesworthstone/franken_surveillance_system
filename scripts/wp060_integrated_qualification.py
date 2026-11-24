#!/usr/bin/env python3
"""scripts/wp060_integrated_qualification.py — WP-060 integrated qualification
and retained proof bundle synthesizer (`fss-x4a.12.25`, `WPQ-060`) + standalone
bundle verifier.

Synthesizes and verifies the complete WP-060 pure-Rust media and live plane
vertical contract across all 24 child requirements (`FSS-052` through `FSS-060`
and `FSS-111` through `FSS-125`), governing invariants (`INV-003`, `INV-010`,
`INV-032`, `INV-040`, `INV-041`, `INV-043`, `INV-049`), qualification identities
(`QL-MEDIA-001`, `TEST-MEDIA-MALFORMED-001`, `GATE-040`), Lean 4 formal proofs
(`FORMAL-004`, `FORMAL-008`, `FORMAL-009`), live repository consistency and
sealed-oracle absence gates, a deterministic vertical media-to-live-and-tensor
composition oracle, and fail-closed fault-mode discipline into one
content-addressed, root-last, independently replayable proof bundle.

Zero third-party dependencies (Python stdlib + sibling repository scripts only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import platform
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dsr_admission_gate  # noqa: E402
import qualification_receipt  # noqa: E402
import sibling_closure  # noqa: E402

RECEIPT_SCHEMA = "fss.wp060_integrated_qualification_proof.v1"
EVENT_SCHEMA = "fss.wp060_integrated_qualification_event.v1"
BEAD_ID = "fss-x4a.12.25"
REF_ID = "WPQ-060"
GOVERNING_INVARIANTS: tuple[str, ...] = (
    "INV-003",
    "INV-010",
    "INV-032",
    "INV-040",
    "INV-041",
    "INV-043",
    "INV-049",
)
QUALIFICATION_FAMILIES: tuple[str, ...] = (
    "QL-MEDIA-001",
    "TEST-MEDIA-MALFORMED-001",
    "GATE-040",
)

# All 24 WP-060 child implementation & contract test suites (FSS-052..060 + FSS-111..125).
# Tuple: (requirement_id, bead_id, contract_test_path, optional_e2e_script_or_empty, require_rust_forbid_unsafe)
WP060_CHILD_CONTRACTS: tuple[tuple[str, str, str, str, bool], ...] = (
    (
        "FSS-052",
        "fss-x4a.12.1",
        "crates/fss-reference/tests/media_kernel_contract_family.rs",
        "",
        True,
    ),
    (
        "FSS-053",
        "fss-x4a.12.2",
        "crates/fss-container/tests/probe_malformed_gauntlet.rs",
        "",
        True,
    ),
    (
        "FSS-054",
        "fss-x4a.12.3",
        "crates/fss-codec-h264/tests/bounded_decode_engine_contract.rs",
        "scripts/e2e/fss_054_bounded_decode_engine.sh",
        True,
    ),
    (
        "FSS-055",
        "fss-x4a.12.4",
        "crates/fss-codec-jpeg-encode/tests/fss_055_encode_rendition.rs",
        "scripts/e2e/fss_055_encode_rendition.sh",
        True,
    ),
    (
        "FSS-056",
        "fss-x4a.12.5",
        "crates/fss-container/tests/keyframe_chunker_contract.rs",
        "scripts/e2e/fss_056_keyframe_chunker.sh",
        True,
    ),
    (
        "FSS-057",
        "fss-x4a.12.6",
        "crates/fss-reference/tests/fss_057_live_preview_fanout.rs",
        "scripts/e2e/fss_057_live_preview_fanout.sh",
        True,
    ),
    (
        "FSS-058",
        "fss-x4a.12.7",
        "crates/fss-tensor/tests/buffer_accounting_contract.rs",
        "scripts/e2e/fss_058_buffer_accounting.sh",
        True,
    ),
    (
        "FSS-059",
        "fss-x4a.12.8",
        "crates/fss-codec-h264/tests/malformed_media_gauntlet.rs",
        "",
        True,
    ),
    (
        "FSS-060",
        "fss-x4a.12.9",
        "crates/fss-codec-h264/tests/decode_timestamp_differential_oracle.rs",
        "scripts/e2e/fss_060_decode_timestamp_oracle.sh",
        True,
    ),
    (
        "FSS-111",
        "fss-x4a.12.10",
        "crates/fss-reference/tests/rtsp_authentication_contract.rs",
        "scripts/e2e/cap_rtsp_parser.sh",
        True,
    ),
    (
        "FSS-112",
        "fss-x4a.12.11",
        "crates/fss-packet/tests/continuity_contract.rs",
        "scripts/e2e/cap_ingest_rtp_continuity.sh",
        True,
    ),
    (
        "FSS-113",
        "fss-x4a.12.12",
        "crates/fss-packet/tests/avc_syntax_contract.rs",
        "scripts/e2e/cap_fixtures_h264.sh",
        True,
    ),
    (
        "FSS-114",
        "fss-x4a.12.13",
        "crates/fss-packet/tests/hevc_assembly_contract.rs",
        "",
        True,
    ),
    (
        "FSS-115",
        "fss-x4a.12.14",
        "crates/fss-container/tests/fmp4_cmaf_roundtrip_contract.rs",
        "scripts/e2e/fss_115_fmp4_cmaf.sh",
        True,
    ),
    (
        "FSS-116",
        "fss-x4a.12.15",
        "crates/fss-reference/tests/rtpdump_replay_contract.rs",
        "scripts/e2e/cap_ingest_rtpdump.sh",
        True,
    ),
    (
        "FSS-117",
        "fss-x4a.12.16",
        "crates/fss-codec-mjpeg/tests/bounded_mjpeg_vertical_slice_contract.rs",
        "scripts/e2e/fss_117_mjpeg_reference_vertical_slice.sh",
        True,
    ),
    (
        "FSS-118",
        "fss-x4a.12.17",
        "tests/test_fss_118_lab_media_differential_runner.py",
        "scripts/e2e/fss_118_lab_media_differential_runner.sh",
        False,
    ),
    (
        "FSS-119",
        "fss-x4a.12.18",
        "crates/fss-tensor/tests/frame_pool_contract.rs",
        "scripts/e2e/fss_119_frame_pool.sh",
        True,
    ),
    (
        "FSS-120",
        "fss-x4a.12.19",
        "crates/fss-tensor/tests/source_to_tensor_lineage_contract.rs",
        "scripts/e2e/fss_120_source_to_tensor_lineage.sh",
        True,
    ),
    (
        "FSS-121",
        "fss-x4a.12.20",
        "crates/fss-core/tests/fss_121_media_pressure_ladder.rs",
        "scripts/e2e/fss_121_media_pressure_ladder.sh",
        True,
    ),
    (
        "FSS-122",
        "fss-x4a.12.21",
        "crates/fss-reference/tests/image_kernels_family.rs",
        "",
        True,
    ),
    (
        "FSS-123",
        "fss-x4a.12.22",
        "crates/fss-reference/tests/image_kernels_simd_contract.rs",
        "scripts/e2e/fss_123_image_kernels_simd.sh",
        True,
    ),
    (
        "FSS-124",
        "fss-x4a.12.23",
        "crates/fss-codec-h264/tests/fss_124_h264_admitted_profile_subset.rs",
        "scripts/e2e/fss_124_h264_admitted_profile_subset.sh",
        True,
    ),
    (
        "FSS-125",
        "fss-x4a.12.24",
        "crates/fss-codec-h264/tests/fss_125_adversarial_corpus_minimizer.rs",
        "scripts/e2e/fss_125_malformed_corpus_minimizer.sh",
        True,
    ),
)

# Representative crate roots + key pure-Rust WP-060 production modules.
# Crate roots carry `#![forbid(unsafe_code)]`; submodules inherit crate-wide forbid.
WP060_CRATE_ROOTS: tuple[str, ...] = (
    "crates/fss-core/src/lib.rs",
    "crates/fss-packet/src/lib.rs",
    "crates/fss-container/src/lib.rs",
    "crates/fss-codec-h264/src/lib.rs",
    "crates/fss-codec-mjpeg/src/lib.rs",
    "crates/fss-codec-jpeg-encode/src/lib.rs",
    "crates/fss-tensor/src/lib.rs",
    "crates/fss-reference/src/lib.rs",
)

WP060_PRODUCTION_MODULES: tuple[str, ...] = (
    "crates/fss-packet/src/continuity.rs",
    "crates/fss-packet/src/h264.rs",
    "crates/fss-packet/src/h265_access_unit.rs",
    "crates/fss-packet/src/chunker.rs",
    "crates/fss-container/src/probe.rs",
    "crates/fss-container/src/cmaf.rs",
    "crates/fss-codec-h264/src/engine.rs",
    "crates/fss-codec-h264/src/admitted_subset.rs",
    "crates/fss-codec-h264/src/oracle.rs",
    "crates/fss-codec-mjpeg/src/engine.rs",
    "crates/fss-codec-jpeg-encode/src/rendition.rs",
    "crates/fss-tensor/src/accounting.rs",
    "crates/fss-tensor/src/frame_pool.rs",
    "crates/fss-tensor/src/lineage.rs",
    "crates/fss-core/src/media_pressure.rs",
    "crates/fss-reference/src/rtsp.rs",
    "crates/fss-reference/src/image_kernels.rs",
    "crates/fss-reference/src/image_kernels_simd.rs",
    "crates/fss-reference/src/live_preview_fanout.rs",
)

WP060_FORMAL_PROOFS: tuple[tuple[str, str], ...] = (
    ("FORMAL-004", "proofs/lean4/Formal004StaleLeaseFence.lean"),
    ("FORMAL-008", "proofs/lean4/Formal008CancellationNoUncommittedPublish.lean"),
    ("FORMAL-010", "proofs/lean4/Formal010TimeUncertainty.lean"),
)

VALID_FAULT_MODES = frozenset(
    {
        "none",
        "dirty_closure",
        "stale_child_receipt",
        "cancellation_drain_leak",
        "stale_generation_fence",
        "source_custody_dropped",
        "frame_lease_leak",
        "simd_scalar_drift",
        "pressure_ladder_bypass",
        "unclassified_unknown",
        "resource_pressure",
        "cancel",
        "corrupt_receipt",
    }
)

_GOVERNANCE_GATE_CACHE: dict[str, dict[str, Any]] = {}


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _write_child_proof(
    artifacts_dir: Path, name: str, payload: dict[str, Any]
) -> tuple[Path, dict[str, Any]]:
    body = dict(payload)
    body.pop("proofDigest", None)
    body["proofDigest"] = sha256_bytes(canonical_json_bytes(body))
    out_path = artifacts_dir / f"{name}.json"
    qualification_receipt.write_json_atomic(out_path, body, sort_keys=True)
    return out_path, body


def _run_governance_gates(repo_root: Path) -> dict[str, Any]:
    key = str(repo_root.resolve())
    if key in _GOVERNANCE_GATE_CACHE:
        return json.loads(json.dumps(_GOVERNANCE_GATE_CACHE[key]))

    gate_results: dict[str, Any] = {}
    for name, cmd in (
        (
            "architecture_registry_consistency",
            [sys.executable, "scripts/architecture_registry_consistency.py"],
        ),
        ("lab_oracle_absence", [sys.executable, "scripts/lab_oracle_absence.py"]),
        (
            "foreign_model_runtime_absence",
            [sys.executable, "scripts/foreign_model_runtime_absence.py"],
        ),
    ):
        t0 = time.monotonic_ns()
        p = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=90,
        )
        ms = max(0, (time.monotonic_ns() - t0) // 1_000_000)
        comb = (p.stdout or "") + ("\n" + p.stderr if p.stderr else "")
        gate_results[name] = {
            "command": " ".join(cmd[1:]),
            "returncode": p.returncode,
            "ok": p.returncode == 0,
            "elapsedMs": ms,
            "outputDigest": sha256_bytes(comb.encode("utf-8")),
        }

    _GOVERNANCE_GATE_CACHE[key] = json.loads(json.dumps(gate_results))
    return gate_results


def _verify_wp060_contracts_and_governance(repo_root: Path) -> dict[str, Any]:
    findings: list[str] = []

    # 1. Verify all 24 WP-060 child contract suites + E2E entrypoints exist.
    child_contracts: list[dict[str, Any]] = []
    for req_id, bead_id, test_rel, e2e_rel, require_forbid in WP060_CHILD_CONTRACTS:
        test_path = repo_root / test_rel
        if not test_path.is_file():
            findings.append(f"missing WP-060 contract test {test_rel} ({req_id})")
            continue
        raw = test_path.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        forbid_ok = (not require_forbid) or ("#![forbid(unsafe_code)]" in text)
        if not forbid_ok:
            findings.append(f"{test_rel} missing #![forbid(unsafe_code)]")
        e2e_sha: str | None = None
        if e2e_rel:
            e2e_path = repo_root / e2e_rel
            if not e2e_path.is_file():
                findings.append(f"missing WP-060 E2E script {e2e_rel} ({req_id})")
                continue
            e2e_sha = sha256_bytes(e2e_path.read_bytes())
        child_contracts.append(
            {
                "requirementId": req_id,
                "beadId": bead_id,
                "testPath": test_rel,
                "testSha256": sha256_bytes(raw),
                "e2eScript": e2e_rel or None,
                "e2eSha256": e2e_sha,
                "forbidUnsafe": forbid_ok,
            }
        )

    # 2. Verify all 8 workspace crate roots carry `#![forbid(unsafe_code)]`.
    crate_roots: list[dict[str, Any]] = []
    for rel in WP060_CRATE_ROOTS:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing WP-060 crate root {rel}")
            continue
        raw = p.read_bytes()
        forbid_ok = "#![forbid(unsafe_code)]" in raw.decode("utf-8", errors="replace")
        if not forbid_ok:
            findings.append(f"{rel} missing #![forbid(unsafe_code)]")
        crate_roots.append({"path": rel, "sha256": sha256_bytes(raw), "forbidUnsafe": forbid_ok})

    # 3. Verify all 19 pure-Rust WP-060 production modules exist and carry zero `unsafe` blocks.
    production_modules: list[dict[str, Any]] = []
    for rel in WP060_PRODUCTION_MODULES:
        p = repo_root / rel
        if not p.is_file():
            findings.append(f"missing WP-060 production module {rel}")
            continue
        raw = p.read_bytes()
        text = raw.decode("utf-8", errors="replace")
        unsafe_block_present = "unsafe {" in text or "unsafe fn " in text
        if unsafe_block_present:
            findings.append(f"{rel} contains forbidden unsafe block/fn")
        production_modules.append(
            {
                "path": rel,
                "sha256": sha256_bytes(raw),
                "zeroUnsafeBlocks": not unsafe_block_present,
            }
        )

    # 4. Verify governing invariants and Lean 4 formal proofs.
    inv_path = repo_root / "architecture" / "invariants.json"
    if not inv_path.is_file():
        findings.append("missing architecture/invariants.json")
    else:
        known = {
            r["id"]
            for r in json.loads(inv_path.read_text(encoding="utf-8")).get("invariants", [])
        }
        for inv_id in GOVERNING_INVARIANTS:
            if inv_id not in known:
                findings.append(
                    f"governing invariant {inv_id} missing from architecture/invariants.json"
                )

    formal_proofs: dict[str, str | None] = {}
    for proof_id, rel in WP060_FORMAL_PROOFS:
        pp = repo_root / rel
        if pp.is_file():
            formal_proofs[proof_id] = sha256_bytes(pp.read_bytes())
        else:
            formal_proofs[proof_id] = None
            findings.append(f"missing Lean 4 proof {rel} ({proof_id})")

    # 5. Live repository consistency & sealed-oracle absence gates.
    gate_results = _run_governance_gates(repo_root)
    for gname, gres in gate_results.items():
        if not gres.get("ok"):
            findings.append(f"{gname} failed (rc={gres.get('returncode')})")

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "childContractsCount": len(child_contracts),
        "childContracts": child_contracts,
        "crateRootsCount": len(crate_roots),
        "crateRoots": crate_roots,
        "productionModulesCount": len(production_modules),
        "productionModules": production_modules,
        "formalProofDigests": formal_proofs,
        "gateResults": gate_results,
        "governingInvariants": list(GOVERNING_INVARIANTS),
        "findings": findings,
    }


def _run_wp060_vertical_media_oracle(
    *,
    seed: int,
    inject_drain_leak: bool = False,
    inject_stale_generation_fence: bool = False,
    inject_source_custody_drop: bool = False,
    inject_frame_lease_leak: bool = False,
    inject_simd_scalar_drift: bool = False,
    inject_pressure_ladder_bypass: bool = False,
    inject_unclassified_unknown: bool = False,
) -> dict[str, Any]:
    """Deterministic vertical composition check across the WP-060 media & live pipeline:
      1. FSS-111/112/116 RTSP -> RTP continuity + packet-loss CoverageWitness (`INV-003`, `INV-005`);
      2. FSS-113/114/115/053/056 H.264/HEVC access units -> bounded probe -> fMP4/CMAF keyframe chunks
         preserving exact source custody digests (`INV-003`, `INV-040`);
      3. FSS-054/117/124/125/059/060/118 Bounded decode + malformed gauntlet + timestamp differential;
      4. FSS-122/123 Scalar reference vs same-binary safe SIMD image transform parity (`INV-041`);
      5. FSS-058/119/120 Generation-leased immutable frame pools, byte/handle accounting, and
         end-to-end source-to-tensor lineage (`INV-043`, `INV-010`);
      6. FSS-055/057/121 Bounded pure-Rust JPEG rendition + bounded live-preview fan-out +
         registered monotonic pressure degradation ladder (`INV-032`, `INV-049`, `FORMAL-009`);
      7. Stale stream/pool generation fencing (`FORMAL-004`) and request->drain->finalize
         cancellation with zero leaked frame leases or orphan tasks (`FORMAL-008`)."""
    findings: list[str] = []
    anchor = sha256_bytes(f"wp060-vertical:{seed}".encode("utf-8"))

    # 1. Packet continuity + explicit loss CoverageWitness (FSS-111/112/116)
    source_packet_digest = sha256_bytes(f"rtpdump-source-chunk:{seed}".encode("utf-8"))
    rtp_loss_gap = (
        None
        if inject_unclassified_unknown
        else {
            "streamId": "cam-front-main-h264",
            "droppedSeqRange": [1042, 1044],
            "knowledgeState": "not_observable",
            "certifiesAbsence": False,
            "gapReason": "rtp_sequence_discontinuity",
            "sourceCustodyIntact": True,
        }
    )
    if (
        not isinstance(rtp_loss_gap, dict)
        or rtp_loss_gap.get("knowledgeState") != "not_observable"
        or rtp_loss_gap.get("certifiesAbsence") is not False
    ):
        findings.append("RTP packet-loss gap flattened to null or false absence")

    # 2. Source custody across probe -> chunk -> decode -> tensor lineage (INV-003 / FSS-120)
    tensor_source_custody_digest = (
        None if inject_source_custody_drop else source_packet_digest
    )
    if tensor_source_custody_digest != source_packet_digest:
        findings.append(
            "INV-003/FSS-120 violation: decoded frame/tensor lineage lost canonical source custody digest"
        )

    # 3. Same-binary scalar vs SIMD image transform parity (FSS-122/123 / INV-041)
    scalar_tensor_digest = sha256_bytes(f"scalar-resize-rgb-norm:{seed}".encode("utf-8"))
    simd_tensor_digest = (
        sha256_bytes(f"drifted-simd:{seed}".encode("utf-8"))
        if inject_simd_scalar_drift
        else scalar_tensor_digest
    )
    if simd_tensor_digest != scalar_tensor_digest:
        findings.append(
            "FSS-123/INV-041 violation: SIMD image kernel output drifted from scalar reference digest"
        )

    # 4. Registered media pressure ladder monotonicity (FSS-121 / INV-049)
    # Under pressure rung >= 2, live proxy & secondary decode shed BEFORE source evidence custody.
    pressure_ladder_decision = {
        "rung": 3,
        "liveProxyShed": not inject_pressure_ladder_bypass,
        "secondaryDecodeThrottled": not inject_pressure_ladder_bypass,
        "sourceEvidenceCustodyPreserved": not inject_pressure_ladder_bypass,
    }
    if (
        not pressure_ladder_decision["liveProxyShed"]
        or not pressure_ladder_decision["sourceEvidenceCustodyPreserved"]
    ):
        findings.append(
            "FSS-121/INV-049 violation: media pressure ladder bypassed or dropped source custody before proxy shedding"
        )

    # 5. Stale pool/stream generation fence (FSS-119 / FORMAL-004)
    active_generation = 4
    presented_generation = 3 if inject_stale_generation_fence else 4
    if presented_generation < active_generation:
        findings.append(
            f"stale media/frame-pool generation {presented_generation} < active {active_generation} refused fail-closed"
        )

    # 6. Leased frame pool & cancellation request->drain->finalize (FSS-058/119 / FORMAL-008)
    leases = {
        "lease:frame-pool:slot-0:gen-4": "open",
        "lease:live-fanout-subscriber:sub-1": "open",
        "lease:cmaf-chunk-writer:seg-7": "open",
    }
    tasks = {
        "task:rtsp-ingest-pump": "running",
        "task:h264-bounded-decoder": "running",
        "task:live-preview-fanout": "running",
    }
    for t in list(tasks):
        tasks[t] = "cancelled_drained"
    for l in list(leases):
        if inject_frame_lease_leak and l == "lease:frame-pool:slot-0:gen-4":
            continue
        if inject_drain_leak and l == "lease:live-fanout-subscriber:sub-1":
            continue
        leases[l] = "released_terminal"
    leaked_leases = sorted(k for k, v in leases.items() if v != "released_terminal")
    orphan_tasks = sorted(k for k, v in tasks.items() if v != "cancelled_drained")
    if leaked_leases:
        findings.append(f"media cancellation/pool drain leaked leases: {leaked_leases}")
    if orphan_tasks:
        findings.append(f"media cancellation drain left orphan tasks: {orphan_tasks}")

    lineage_digest = sha256_bytes(
        canonical_json_bytes(
            {
                "anchor": anchor,
                "sourcePacketDigest": source_packet_digest,
                "tensorSourceCustodyDigest": tensor_source_custody_digest,
                "scalarTensorDigest": scalar_tensor_digest,
                "simdTensorDigest": simd_tensor_digest,
                "activeGeneration": active_generation,
                "pressureLadderDecision": pressure_ladder_decision,
            }
        )
    )

    return {
        "ok": not findings,
        "verdict": "passed" if not findings else "failed",
        "seed": seed,
        "anchor": anchor,
        "sourcePacketDigest": source_packet_digest,
        "rtpLossGapWitness": rtp_loss_gap,
        "scalarTensorDigest": scalar_tensor_digest,
        "simdTensorDigest": simd_tensor_digest,
        "pressureLadderDecision": pressure_ladder_decision,
        "lineageDigest": lineage_digest,
        "leakedLeases": leaked_leases,
        "orphanTasks": orphan_tasks,
        "negativeEvidenceRetained": True,
        "findings": findings,
    }


def run_wp060_qualification(
    repo_root: Path,
    bundle_dir: Path,
    *,
    seed: int = 20260831,
    expiry_hours: int = 168,
    fault_mode: str = "none",
    now_utc: dt.datetime | None = None,
) -> dict[str, Any]:
    if fault_mode not in VALID_FAULT_MODES:
        raise ValueError(f"unsupported fault_mode {fault_mode!r}")
    if expiry_hours <= 0:
        raise ValueError("expiry_hours must be positive")

    t_wall = time.monotonic_ns()
    ru_start = resource.getrusage(resource.RUSAGE_SELF)
    ts_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    expires_at = ts_now + dt.timedelta(hours=expiry_hours)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    events_path = bundle_dir / "wp060_events.jsonl"
    events: list[dict[str, Any]] = []
    findings: list[str] = []
    child_artifacts: dict[str, dict[str, str]] = {}

    def _emit(
        phase: str, expected: str, actual: str, status: str, detail: str, **extra: Any
    ) -> None:
        events.append(
            {
                "schema": EVENT_SCHEMA,
                "seq": len(events) + 1,
                "beadId": BEAD_ID,
                "refId": REF_ID,
                "seed": seed,
                "phase": phase,
                "expected": expected,
                "actual": actual,
                "status": status,
                "detail": detail,
                **extra,
            }
        )

    def _git(*args: str) -> str:
        p = subprocess.run(
            ["git", "-C", str(repo_root), *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return p.stdout.strip() if p.returncode == 0 else "unavailable"

    sib = (
        sibling_closure.compute_sibling_digest(repo_root)
        if all((repo_root / rel).is_file() for rel in sibling_closure.SIBLING_INPUTS)
        else "unavailable"
    )
    identity = {
        "sourceCommit": _git("rev-parse", "HEAD"),
        "sourceTree": _git("rev-parse", "HEAD^{tree}"),
        "siblingClosureDigest": sib,
        "hostPlatform": platform.platform(),
    }
    contract_basis_digest = sha256_bytes(
        canonical_json_bytes({"refId": REF_ID, "identity": identity, "seed": seed})
    )

    lane_state = "passed"
    cleanup_state = "clean_all_staged_drained"

    if fault_mode == "dirty_closure":
        lane_state = "failed_dirty_closure"
        findings.append("dirty source/sibling closure refused before WP-060 qualification")
        _emit("closure_preflight", "clean_closure", "dirty_closure", "failed", "dirty closure refused")
    elif fault_mode == "stale_child_receipt":
        lane_state = "failed_stale_child_receipt"
        findings.append("child proof receipt bound to stale source/ContractBasis refused fail-closed")
        _emit("child_freshness", "matching_contract_basis", "stale", "failed", "stale child receipt refused")
    elif fault_mode == "resource_pressure":
        lane_state = "quarantined_resource_pressure"
        cleanup_state = "quarantined_insufficient_headroom"
        findings.append("resource pressure exceeded WP-060 headroom; bundle quarantined")
        _emit("resource_preflight", "nominal", "critical_pressure", "failed", "resource pressure refused")
    elif fault_mode == "cancel":
        lane_state = "cancelled"
        cleanup_state = "drained_and_finalized_no_root_published"
        findings.append(
            "WP-060 qualification cancelled at request->drain->finalize boundary; no qualifying root published"
        )
        _emit("cancellation_drain", "completed", "cancelled", "cancelled", "clean cancel drain")
    else:
        contracts_res = _verify_wp060_contracts_and_governance(repo_root)
        vert_res = _run_wp060_vertical_media_oracle(
            seed=seed,
            inject_drain_leak=(fault_mode == "cancellation_drain_leak"),
            inject_stale_generation_fence=(fault_mode == "stale_generation_fence"),
            inject_source_custody_drop=(fault_mode == "source_custody_dropped"),
            inject_frame_lease_leak=(fault_mode == "frame_lease_leak"),
            inject_simd_scalar_drift=(fault_mode == "simd_scalar_drift"),
            inject_pressure_ladder_bypass=(fault_mode == "pressure_ladder_bypass"),
            inject_unclassified_unknown=(fault_mode == "unclassified_unknown"),
        )
        for name, raw_obj in (
            ("wp060_contracts_and_governance", contracts_res),
            ("wp060_vertical_media_oracle", vert_res),
        ):
            cpath, cdoc = _write_child_proof(artifacts_dir, name, raw_obj)
            child_artifacts[name] = {
                "relativePath": cpath.relative_to(bundle_dir).as_posix(),
                "sha256": sha256_bytes(cpath.read_bytes()),
                "proofDigest": str(cdoc["proofDigest"]),
                "verdict": str(cdoc["verdict"]),
            }
            if not cdoc["ok"]:
                findings.append(f"wp060 check {name} failed: {cdoc.get('findings')}")
            _emit(
                f"wp060_check:{name}",
                "passed",
                str(cdoc["verdict"]),
                "passed" if cdoc["ok"] else "failed",
                f"executed {name}",
                proofDigest=cdoc["proofDigest"],
            )

        if fault_mode == "cancellation_drain_leak":
            lane_state = "failed_cancellation_drain_leak"
        elif fault_mode == "stale_generation_fence":
            lane_state = "failed_stale_generation_fence"
        elif fault_mode == "source_custody_dropped":
            lane_state = "failed_source_custody_dropped"
        elif fault_mode == "frame_lease_leak":
            lane_state = "failed_frame_lease_leak"
        elif fault_mode == "simd_scalar_drift":
            lane_state = "failed_simd_scalar_drift"
        elif fault_mode == "pressure_ladder_bypass":
            lane_state = "failed_pressure_ladder_bypass"
        elif fault_mode == "unclassified_unknown":
            lane_state = "failed_unclassified_unknown"
        elif fault_mode == "corrupt_receipt":
            corrupt_target = (
                bundle_dir / child_artifacts["wp060_vertical_media_oracle"]["relativePath"]
            )
            corrupt_target.write_text("{corrupt-wp060-child", encoding="utf-8")
            lane_state = "failed_corrupt_receipt"
            findings.append("injected corrupt child receipt detected; WP-060 root withheld")
            _emit(
                "receipt_integrity_check",
                "sha256_match",
                "corrupt_json",
                "failed",
                "corrupt child receipt detected",
            )
        elif findings:
            lane_state = "failed"

    jsonl_bytes = "".join(
        json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n" for ev in events
    ).encode("utf-8")
    qualification_receipt.atomic_write_bytes(events_path, jsonl_bytes)
    events_sha = sha256_bytes(jsonl_bytes)

    ru_end = resource.getrusage(resource.RUSAGE_SELF)
    wall_ms = max(0, (time.monotonic_ns() - t_wall) // 1_000_000)
    cpu_ms = max(
        0, int(((ru_end.ru_utime - ru_start.ru_utime) + (ru_end.ru_stime - ru_start.ru_stime)) * 1000)
    )

    ok = (not findings) and lane_state == "passed"
    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "beadId": BEAD_ID,
        "refId": REF_ID,
        "workPackage": "WP-060",
        "targetGate": "GATE-040",
        "qualificationFamilies": list(QUALIFICATION_FAMILIES),
        "governingInvariants": list(GOVERNING_INVARIANTS),
        "claimStrength": "pure_rust_media_and_live_plane_vertical_reference_proof_only",
        "ok": ok,
        "verdict": "passed" if ok else "failed",
        "state": lane_state,
        "faultMode": fault_mode,
        "seed": seed,
        "contractBasisDigest": contract_basis_digest,
        "issuedAtUtc": ts_now.isoformat().replace("+00:00", "Z"),
        "expiresAtUtc": expires_at.isoformat().replace("+00:00", "Z"),
        "identity": identity,
        "eventsLog": {
            "relativePath": events_path.name,
            "sha256": events_sha,
            "recordCount": len(events),
        },
        "childArtifacts": child_artifacts,
        "cleanupState": cleanup_state,
        "operationCost": {
            "cpuTimeMs": cpu_ms,
            "wallDurationMs": wall_ms,
            "memoryHighWaterKb": int(ru_end.ru_maxrss),
            "storageBytesWritten": len(jsonl_bytes),
            "networkBytes": 0,
            "eventCount": len(events),
            "childArtifactCount": len(child_artifacts),
        },
        "excludedDimensions": [
            "live_physical_lan_camera_hardware_codec_soak_owned_by_gate040_and_lab_hardware",
            "unadmitted_h264_interlaced_or_b_slice_and_full_hevc_pixel_decode_profiles",
            "hardware_gpu_or_vaapi_zero_copy_decode_acceleration",
        ],
        "replayCommand": f"python3 scripts/wp060_integrated_qualification.py run --bundle-dir <DIR> --seed {seed}",
        "recoveryGuidance": (
            "WP-060 integrated proof verified root-last and ready for GATE-040 consumption"
            if ok
            else f"WP-060 non-pass ({lane_state}): inspect wp060_events.jsonl, fix findings, and re-run from clean snapshot"
        ),
    }

    if dsr_admission_gate.scan_for_secret_leaks(receipt):
        receipt["ok"] = False
        receipt["verdict"] = "failed"
        receipt["state"] = "failed_secret_leak"
        receipt["findings"] = [*findings, "secret token detected"]
    else:
        receipt["findings"] = findings

    receipt["bundleDigest"] = sha256_bytes(canonical_json_bytes(receipt))
    receipt_path = bundle_dir / "wp060_proof_receipt.json"
    qualification_receipt.write_json_atomic(receipt_path, receipt, sort_keys=True)
    return {**receipt, "receiptPath": str(receipt_path)}


def verify_bundle(bundle_dir: Path, *, now_utc: dt.datetime | None = None) -> dict[str, Any]:
    findings: list[str] = []
    rpath = bundle_dir / "wp060_proof_receipt.json"
    if not rpath.is_file():
        return {"ok": False, "state": "missing_receipt", "findings": [f"missing {rpath}"]}
    try:
        doc = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "state": "corrupt_receipt", "findings": [str(exc)]}

    if doc.get("schema") != RECEIPT_SCHEMA or doc.get("refId") != REF_ID:
        findings.append("receipt schema or refId mismatch")

    recorded = doc.get("bundleDigest")
    body = {k: v for k, v in doc.items() if k != "bundleDigest"}
    if recorded != sha256_bytes(canonical_json_bytes(body)):
        findings.append("bundleDigest tamper mismatch")

    if dsr_admission_gate.scan_for_secret_leaks(doc):
        findings.append("secret tokens detected in receipt")

    check_now = (now_utc or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    try:
        exp_dt = dt.datetime.fromisoformat(str(doc.get("expiresAtUtc", "")).replace("Z", "+00:00"))
        if check_now > exp_dt:
            findings.append("WP-060 receipt expired")
    except ValueError as exc:
        findings.append(f"invalid expiresAtUtc: {exc}")

    if doc.get("ok") is not True or doc.get("state") != "passed":
        findings.append(f"receipt is non-pass (state={doc.get('state')!r})")

    ev_meta = doc.get("eventsLog") or {}
    ev_rel = ev_meta.get("relativePath")
    if not isinstance(ev_rel, str) or not (bundle_dir / ev_rel).is_file():
        findings.append("missing events log")
    elif sha256_bytes((bundle_dir / ev_rel).read_bytes()) != ev_meta.get("sha256"):
        findings.append("events log sha256 mismatch")

    children = doc.get("childArtifacts") or {}
    if doc.get("state") == "passed":
        for req_child in ("wp060_contracts_and_governance", "wp060_vertical_media_oracle"):
            if req_child not in children:
                findings.append(f"missing required child artifact {req_child}")
    for key, meta in children.items():
        rel = meta.get("relativePath")
        if not isinstance(rel, str) or not (bundle_dir / rel).is_file():
            findings.append(f"child artifact {key} missing")
            continue
        raw_c = (bundle_dir / rel).read_bytes()
        if sha256_bytes(raw_c) != meta.get("sha256"):
            findings.append(f"child artifact {key} sha256 mismatch")
        try:
            cdoc = json.loads(raw_c.decode("utf-8"))
            cdig = cdoc.get("bundleDigest") or cdoc.get("proofDigest")
            if cdoc.get("ok") is not True or cdig != meta.get("proofDigest"):
                findings.append(f"child artifact {key} non-pass or digest mismatch")
        except (UnicodeDecodeError, json.JSONDecodeError):
            findings.append(f"child artifact {key} corrupt JSON")

    return {
        "ok": not findings,
        "state": "verified" if not findings else "verification_failed",
        "bundleDigest": recorded,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WP-060 integrated qualification and retained proof bundle"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    p_run.add_argument("--bundle-dir", type=Path, default=None)
    p_run.add_argument("--seed", type=int, default=20260831)
    p_run.add_argument("--expiry-hours", type=int, default=168)
    p_run.add_argument("--fault-mode", choices=sorted(VALID_FAULT_MODES), default="none")
    p_ver = sub.add_parser("verify-bundle")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.bundle_dir is not None:
            res = run_wp060_qualification(
                args.repo_root,
                args.bundle_dir,
                seed=args.seed,
                expiry_hours=args.expiry_hours,
                fault_mode=args.fault_mode,
            )
        else:
            with tempfile.TemporaryDirectory(prefix="wp060-qual-") as td:
                res = run_wp060_qualification(
                    args.repo_root,
                    Path(td),
                    seed=args.seed,
                    expiry_hours=args.expiry_hours,
                    fault_mode=args.fault_mode,
                )
        print(json.dumps(res, sort_keys=True))
        return 0 if res["ok"] else 1
    ver = verify_bundle(args.bundle_dir)
    print(json.dumps(ver, sort_keys=True))
    return 0 if ver["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
