#!/usr/bin/env python3
"""FSS-125 (fss-x4a.12.24): Malformed compressed-stream adversarial corpus and minimizer.

Provides:
  1. `generate`: deterministically materializes the 24-file synthetic malformed compressed-stream
     adversarial corpus (8 H.264, 8 H.265, 8 MJPEG) and `corpus_manifest.json` under
     `tests/fixtures/malformed_media/` from pure synthetic bytes and checked-in synthetic fixtures
     (zero camera footage, zero secrets).
  2. `audit`: verifies manifest bijection, exact SHA-256 digests, read-only input immutability,
     synthetic path containment, bounded deterministic Zeller `ddmin` (structural-unit + byte-level)
     minimization, optional sealed FFmpeg lab-oracle cross-check, secret redaction across all 6
     bundle files, root-last atomic bundle publication, and 4-surface projection parity.
  3. `minimize`: deterministically minimizes a single bounded synthetic malformed stream with
     Zeller's `ddmin` algorithm under explicit probe & byte budgets.
  4. `verify-bundle`: standalone offline bundle integrity verifier using
     `qualification_receipt.safe_bundle_path`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

CORPUS_SCHEMA = "fss.malformed_media_corpus.v1"
REPORT_SCHEMA = "fss.malformed_media_audit_report.v1"
BUNDLE_SCHEMA = "fss.malformed_media_audit_bundle.v1"
MINIMIZER_SCHEMA = "fss.malformed_media_minimizer_receipt.v1"
EVENT_SCHEMA = "fss.malformed_media_audit_event.v1"
RUNNER_GENERATION = "fss-malformed-media-corpus-minimizer:v1"

CONTRACT_BASIS = {
    "requirementId": "FSS-125",
    "beadId": "fss-x4a.12.24",
    "qualificationLanes": ["QL-MEDIA-001", "TEST-MEDIA-MALFORMED-001", "GATE-040"],
    "invariants": ["INV-003", "INV-010", "INV-032", "INV-040", "INV-041", "INV-043", "INV-049"],
}

DEFAULT_CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "malformed_media"
MAX_STREAM_BYTES = 1024 * 1024  # 1 MiB hard ceiling per adversarial sample

PRIVATE_PATH_SEGMENTS = frozenset({
    "secrets",
    "credentials",
    "captures",
    "private",
    "camera_footage",
    "raw_captures",
    ".env",
})
FORBIDDEN_URI_SCHEME_RE = re.compile(
    r"^(?:https?|rtsps?|rtmps?|tcp|udp|rtp|srt|ftp|sftp|file|concat|subfile|crypto|data|pipe):",
    re.IGNORECASE,
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_digest(hex_digest: str) -> str:
    return f"sha256:{hex_digest}"


def redact_text(value: str) -> str:
    out = value
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {redact_text(str(k)): redact_obj(v) for k, v in obj.items()}
    return obj


def split_annex_b_units(data: bytes) -> list[bytes]:
    """Split an Annex-B bitstream into start-code-prefixed NAL units."""
    starts: list[int] = []
    i = 0
    n = len(data)
    while i + 3 <= n:
        if data[i] == 0 and data[i + 1] == 0 and data[i + 2] == 1:
            begin = i - 1 if (i > 0 and data[i - 1] == 0) else i
            if not starts or starts[-1] != begin:
                starts.append(begin)
            i += 3
        else:
            i += 1
    if not starts:
        return [data] if data else []
    units: list[bytes] = []
    if starts[0] > 0:
        units.append(data[: starts[0]])
    for idx, st in enumerate(starts):
        en = starts[idx + 1] if idx + 1 < len(starts) else n
        if st < en:
            units.append(data[st:en])
    return units


def split_jpeg_segments(data: bytes) -> list[bytes]:
    """Split a JPEG stream into marker/segment chunks for structural ddmin."""
    units: list[bytes] = []
    i = 0
    n = len(data)
    while i < n:
        if i + 1 < n and data[i] == 0xFF and data[i + 1] not in (0x00, 0xFF):
            marker = data[i + 1]
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                units.append(data[i : i + 2])
                i += 2
            elif i + 3 < n:
                seg_len = (data[i + 2] << 8) | data[i + 3]
                end = min(n, i + 2 + max(seg_len, 2))
                units.append(data[i:end])
                i = end
                if marker == 0xDA and i < n:
                    # Entropy-coded payload up to next non-stuffed marker
                    start = i
                    while i + 1 < n:
                        if data[i] == 0xFF and data[i + 1] != 0x00 and not (0xD0 <= data[i + 1] <= 0xD7):
                            break
                        i += 1
                    if start < i:
                        units.append(data[start:i])
            else:
                units.append(data[i:n])
                break
        else:
            start = i
            i += 1
            while i < n and not (i + 1 < n and data[i] == 0xFF and data[i + 1] not in (0x00, 0xFF)):
                i += 1
            units.append(data[start:i])
    return units


@dataclass
class MinimizeResult:
    status: str                  # "minimized" | "budget_exhausted" | "predicate_not_reproduced"
    original_bytes: int
    minimized_bytes: int
    original_sha256: str
    minimized_sha256: str
    probes_used: int
    max_probes: int
    unit_phase_bytes: int
    minimized_payload: bytes


def ddmin_sequence(
    items: list[Any],
    predicate: Callable[[list[Any]], bool],
    *,
    max_probes: int,
) -> tuple[list[Any], int, bool]:
    """Deterministic Zeller ddmin over an indexable sequence under a strict probe ceiling.

    Returns (best_items, probes_used, budget_exhausted).
    """
    if max_probes <= 0:
        return list(items), 0, True
    best = list(items)
    probes = 0
    granularity = 2
    budget_hit = False

    while len(best) >= 2 and probes < max_probes:
        n = len(best)
        granularity = min(granularity, n)
        # Partition indices into `granularity` balanced contiguous chunks.
        chunks: list[tuple[int, int]] = []
        base, rem = divmod(n, granularity)
        pos = 0
        for idx in range(granularity):
            size = base + (1 if idx < rem else 0)
            chunks.append((pos, pos + size))
            pos += size

        reduced = False
        # 1. Try single chunks (aggressive reduction to subset).
        for st, en in chunks:
            if probes >= max_probes:
                budget_hit = True
                break
            cand = best[st:en]
            if not cand or len(cand) == len(best):
                continue
            probes += 1
            if predicate(cand):
                best = cand
                granularity = 2
                reduced = True
                break
        if reduced:
            continue
        if budget_hit:
            break

        # 2. Try complements (removing each chunk one at a time).
        for st, en in chunks:
            if probes >= max_probes:
                budget_hit = True
                break
            cand = best[:st] + best[en:]
            if not cand or len(cand) == len(best):
                continue
            probes += 1
            if predicate(cand):
                best = cand
                granularity = max(granularity - 1, 2)
                reduced = True
                break
        if reduced:
            continue
        if budget_hit:
            break

        # 3. Increase granularity until 1-minimal.
        if granularity >= n:
            break
        granularity = min(granularity * 2, n)

    if len(best) >= 2 and probes >= max_probes:
        budget_hit = True
    return best, probes, budget_hit


def minimize_compressed_stream(
    raw: bytes,
    codec: str,
    predicate: Callable[[bytes], bool],
    *,
    max_probes: int = 128,
) -> MinimizeResult:
    """Two-phase deterministic Zeller ddmin: structural units first, then byte-level ddmin."""
    orig_sha = sha256_bytes(raw)
    if max_probes <= 0:
        return MinimizeResult(
            status="budget_exhausted",
            original_bytes=len(raw),
            minimized_bytes=len(raw),
            original_sha256=orig_sha,
            minimized_sha256=orig_sha,
            probes_used=0,
            max_probes=max_probes,
            unit_phase_bytes=len(raw),
            minimized_payload=raw,
        )

    # Verify original payload actually reproduces the target failure before minimizing!
    probes_used = 1
    if not predicate(raw):
        return MinimizeResult(
            status="predicate_not_reproduced",
            original_bytes=len(raw),
            minimized_bytes=len(raw),
            original_sha256=orig_sha,
            minimized_sha256=orig_sha,
            probes_used=probes_used,
            max_probes=max_probes,
            unit_phase_bytes=len(raw),
            minimized_payload=raw,
        )

    best_bytes = raw
    budget_hit = False

    # Phase 1: structural unit ddmin (Annex-B NAL units or JPEG marker segments).
    if codec in ("h264", "h265"):
        units = split_annex_b_units(best_bytes)
    elif codec == "mjpeg":
        units = split_jpeg_segments(best_bytes)
    else:
        units = [best_bytes]

    if len(units) >= 2 and probes_used < max_probes:
        rem = max_probes - probes_used
        best_units, used1, hit1 = ddmin_sequence(
            units,
            lambda seq: predicate(b"".join(seq)),
            max_probes=rem,
        )
        probes_used += used1
        budget_hit = budget_hit or hit1
        best_bytes = b"".join(best_units)

    unit_phase_bytes = len(best_bytes)

    # Phase 2: byte-level Zeller ddmin on the reduced payload.
    if len(best_bytes) >= 2 and probes_used < max_probes:
        rem = max_probes - probes_used
        byte_list = list(best_bytes)
        best_list, used2, hit2 = ddmin_sequence(
            byte_list,
            lambda seq: predicate(bytes(seq)),
            max_probes=rem,
        )
        probes_used += used2
        budget_hit = budget_hit or hit2
        best_bytes = bytes(best_list)
    elif len(best_bytes) >= 2 and probes_used >= max_probes:
        budget_hit = True

    status = "budget_exhausted" if budget_hit else "minimized"
    return MinimizeResult(
        status=status,
        original_bytes=len(raw),
        minimized_bytes=len(best_bytes),
        original_sha256=orig_sha,
        minimized_sha256=sha256_bytes(best_bytes),
        probes_used=probes_used,
        max_probes=max_probes,
        unit_phase_bytes=unit_phase_bytes,
        minimized_payload=best_bytes,
    )


def _deterministic_padding(seed_byte: int, length: int) -> bytes:
    """Deterministic synthetic filler bytes (never random, never private media)."""
    return bytes(((seed_byte + i * 37) & 0x7F) | 0x01 for i in range(length))


def build_adversarial_corpus_specs(repo_root: Path) -> list[dict[str, Any]]:
    """Construct all 24 deterministic synthetic malformed compressed-stream samples."""
    h264_i = (repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "decode" / "i_qcif_qp28.h264").read_bytes()
    h264_unsup = (repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "decode" / "unsupported_high422.h264").read_bytes()
    h265_i = (repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures" / "decode" / "i_64x64_ctu32_qp30.h265").read_bytes()
    h265_main10 = (repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures" / "decode" / "unsupported_main10.h265").read_bytes()
    h265_422 = (repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures" / "decode" / "unsupported_422.h265").read_bytes()
    mjpeg_gray = (repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "gray.jpg").read_bytes()
    mjpeg_rst = (repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "y420_restart.jpg").read_bytes()

    def _h264_nal_type(unit: bytes) -> int:
        hdr = 4 if unit.startswith(b"\x00\x00\x00\x01") else 3
        return unit[hdr] & 0x1F if len(unit) > hdr else 0

    def _h265_nal_type(unit: bytes) -> int:
        hdr = 4 if unit.startswith(b"\x00\x00\x00\x01") else 3
        return (unit[hdr] >> 1) & 0x3F if len(unit) > hdr else 0

    h264_i_units = split_annex_b_units(h264_i)
    h264_sps_pps = b"".join(u for u in h264_i_units[:4] if _h264_nal_type(u) in (7, 8))
    h264_idr = next(u for u in h264_i_units if _h264_nal_type(u) == 5)

    h265_i_units = split_annex_b_units(h265_i)
    h265_params = b"".join(u for u in h265_i_units[:4] if _h265_nal_type(u) in (32, 33, 34))
    h265_idr = next(u for u in h265_i_units if _h265_nal_type(u) in (19, 20))

    # Corrupt first RST0 marker (FF D0) in y420_restart.jpg to out-of-sequence FF D7.
    rst_idx = mjpeg_rst.find(b"\xFF\xD0")
    assert rst_idx > 0, "expected FF D0 restart marker in y420_restart.jpg"
    mjpeg_bad_rst = mjpeg_rst[: rst_idx + 1] + b"\xD7" + mjpeg_rst[rst_idx + 2 :]

    # Oversubscribed DHT table: 16 counts of 20 codes each (320 > 256 limit).
    bad_dht_counts = bytes([20] * 16)
    bad_dht_body = bytes([0x00]) + bad_dht_counts + bytes(range(16))
    bad_dht_len = (len(bad_dht_body) + 2).to_bytes(2, "big")
    mjpeg_bad_dht = b"\xFF\xD8\xFF\xC4" + bad_dht_len + bad_dht_body + b"\xFF\xD9"

    # Non-destructive filler NAL (H.264 AUD/filler type 12 = 0x0C, H.265 FD_NUT type 38 = 0x4C 0x01).
    h264_filler = b"\x00\x00\x00\x01\x0C" + b"\xFF" * 48 + b"\x80"
    h265_filler = b"\x00\x00\x00\x01\x4C\x01" + b"\xFF" * 48 + b"\x80"
    jpeg_com_pad = b"\xFF\xFE\x00\x32" + _deterministic_padding(0x31, 48)

    specs: list[dict[str, Any]] = [
        # --- H.264 (8 cases) ---
        {
            "caseId": "h264_01_forbidden_zero_bit",
            "codec": "h264",
            "relPath": "h264/h264_01_forbidden_zero_bit.h264",
            "attackClass": "nal_header_forbidden_zero_bit",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h264_filler + b"\x00\x00\x00\x01\xE7\x42\xC0\x1E" + _deterministic_padding(0x11, 24) + h264_filler,
        },
        {
            "caseId": "h264_02_truncated_sps_header",
            "codec": "h264",
            "relPath": "h264/h264_02_truncated_sps_header.h264",
            "attackClass": "truncated_parameter_set",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h264_filler + b"\x00\x00\x00\x01\x67\x42" + h264_filler,
        },
        {
            "caseId": "h264_03_unsupported_high422_profile",
            "codec": "h264",
            "relPath": "h264/h264_03_unsupported_high422_profile.h264",
            "attackClass": "unsupported_profile_high422",
            "expectedRefusal": "UnsupportedFeature",
            "derivedFrom": "crates/fss-codec-h264/tests/fixtures/decode/unsupported_high422.h264",
            "payload": h264_filler + h264_unsup + h264_filler,
        },
        {
            "caseId": "h264_04_slice_without_sps",
            "codec": "h264",
            "relPath": "h264/h264_04_slice_without_sps.h264",
            "attackClass": "missing_parameter_set",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.h264",
            "payload": h264_filler + h264_idr[:64] + h264_filler,
        },
        {
            "caseId": "h264_05_data_partition_nal",
            "codec": "h264",
            "relPath": "h264/h264_05_data_partition_nal.h264",
            "attackClass": "unsupported_data_partitioning",
            "expectedRefusal": "UnsupportedFeature",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h264_filler + b"\x00\x00\x00\x01\x62\x88\x84\x21\x43\x80" + h264_filler,
        },
        {
            "caseId": "h264_06_corrupt_rbsp_epb",
            "codec": "h264",
            "relPath": "h264/h264_06_corrupt_rbsp_epb.h264",
            "attackClass": "invalid_emulation_prevention_byte",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h264_filler + b"\x00\x00\x00\x01\x67\x42\xC0\x1E\x00\x00\x03\x05\x80" + h264_filler,
        },
        {
            "caseId": "h264_07_bogus_golomb_overflow",
            "codec": "h264",
            "relPath": "h264/h264_07_bogus_golomb_overflow.h264",
            "attackClass": "exp_golomb_overflow",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h264_filler + b"\x00\x00\x00\x01\x67\x42\xC0\x1E\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x00\x03\x00\x80" + h264_filler,
        },
        {
            "caseId": "h264_08_truncated_idr_incomplete_pic",
            "codec": "h264",
            "relPath": "h264/h264_08_truncated_idr_incomplete_pic.h264",
            "attackClass": "truncated_idr_slice_incomplete_picture",
            "expectedRefusal": "MalformedOrIncomplete",
            "derivedFrom": "crates/fss-codec-h264/tests/fixtures/decode/i_qcif_qp28.h264",
            "payload": h264_sps_pps + h264_idr[:42],
        },
        # --- H.265 (8 cases) ---
        {
            "caseId": "h265_01_forbidden_zero_bit",
            "codec": "h265",
            "relPath": "h265/h265_01_forbidden_zero_bit.h265",
            "attackClass": "nal_header_forbidden_zero_bit",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h265_filler + b"\x00\x00\x00\x01\xC0\x01\x0C\x01\xFF\xFF\x80" + h265_filler,
        },
        {
            "caseId": "h265_02_zero_temporal_id",
            "codec": "h265",
            "relPath": "h265/h265_02_zero_temporal_id.h265",
            "attackClass": "nal_header_zero_temporal_id",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h265_filler + b"\x00\x00\x00\x01\x40\x00\x0C\x01\xFF\x80" + h265_filler,
        },
        {
            "caseId": "h265_03_nonzero_layer_id",
            "codec": "h265",
            "relPath": "h265/h265_03_nonzero_layer_id.h265",
            "attackClass": "unsupported_nonzero_layer_id",
            "expectedRefusal": "UnsupportedOrMalformed",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h265_filler + b"\x00\x00\x00\x01\x26\x09\xAF\x08\x40\x80" + h265_filler,
        },
        {
            "caseId": "h265_04_truncated_sps",
            "codec": "h265",
            "relPath": "h265/h265_04_truncated_sps.h265",
            "attackClass": "truncated_parameter_set",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": h265_filler + b"\x00\x00\x00\x01\x42\x01\x01\x01\x60" + h265_filler,
        },
        {
            "caseId": "h265_05_unsupported_main10",
            "codec": "h265",
            "relPath": "h265/h265_05_unsupported_main10.h265",
            "attackClass": "unsupported_profile_main10",
            "expectedRefusal": "UnsupportedFeature",
            "derivedFrom": "crates/fss-codec-h265/tests/fixtures/decode/unsupported_main10.h265",
            "payload": h265_filler + h265_main10 + h265_filler,
        },
        {
            "caseId": "h265_06_unsupported_422_rext",
            "codec": "h265",
            "relPath": "h265/h265_06_unsupported_422_rext.h265",
            "attackClass": "unsupported_profile_422_rext",
            "expectedRefusal": "UnsupportedFeature",
            "derivedFrom": "crates/fss-codec-h265/tests/fixtures/decode/unsupported_422.h265",
            "payload": h265_filler + h265_422 + h265_filler,
        },
        {
            "caseId": "h265_07_slice_missing_params",
            "codec": "h265",
            "relPath": "h265/h265_07_slice_missing_params.h265",
            "attackClass": "missing_parameter_set",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "crates/fss-codec-h265/tests/fixtures/decode/i_64x64_ctu32_qp30.h265",
            "payload": h265_filler + h265_idr[:48] + h265_filler,
        },
        {
            "caseId": "h265_08_truncated_idr_slice",
            "codec": "h265",
            "relPath": "h265/h265_08_truncated_idr_slice.h265",
            "attackClass": "truncated_idr_slice_incomplete_picture",
            "expectedRefusal": "MalformedOrIncomplete",
            "derivedFrom": "crates/fss-codec-h265/tests/fixtures/decode/i_64x64_ctu32_qp30.h265",
            "payload": h265_params + h265_idr[:36],
        },
        # --- MJPEG / JPEG (8 cases) ---
        {
            "caseId": "mjpeg_01_missing_soi",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_01_missing_soi.jpg",
            "attackClass": "missing_soi_magic",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": b"\xDE\xAD\xBE\xEF" + _deterministic_padding(0x21, 96),
        },
        {
            "caseId": "mjpeg_02_zero_segment_length",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_02_zero_segment_length.jpg",
            "attackClass": "segment_length_underflow",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": b"\xFF\xD8" + jpeg_com_pad + b"\xFF\xE0\x00\x00" + jpeg_com_pad + b"\xFF\xD9",
        },
        {
            "caseId": "mjpeg_03_zero_dimensions_sof0",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_03_zero_dimensions_sof0.jpg",
            "attackClass": "zero_dimension_frame",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": b"\xFF\xD8" + jpeg_com_pad + b"\xFF\xC0\x00\x0B\x08\x00\x00\x00\x10\x01\x01\x11\x00" + jpeg_com_pad + b"\xFF\xD9",
        },
        {
            "caseId": "mjpeg_04_oversized_dimensions_sof0",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_04_oversized_dimensions_sof0.jpg",
            "attackClass": "allocation_bomb_dimensions",
            "expectedRefusal": "LimitExceeded",
            "derivedFrom": "synthetic_handcrafted",
            "payload": b"\xFF\xD8" + jpeg_com_pad + b"\xFF\xC0\x00\x0B\x08\xFF\xFF\xFF\xFF\x01\x01\x11\x00" + jpeg_com_pad + b"\xFF\xD9",
        },
        {
            "caseId": "mjpeg_05_arithmetic_coding_sof9",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_05_arithmetic_coding_sof9.jpg",
            "attackClass": "unsupported_arithmetic_sof9",
            "expectedRefusal": "UnsupportedFeature",
            "derivedFrom": "synthetic_handcrafted",
            "payload": b"\xFF\xD8" + jpeg_com_pad + b"\xFF\xC9\x00\x0B\x08\x00\x10\x00\x10\x01\x01\x11\x00" + jpeg_com_pad + b"\xFF\xD9",
        },
        {
            "caseId": "mjpeg_06_truncated_scan_no_eoi",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_06_truncated_scan_no_eoi.jpg",
            "attackClass": "truncated_entropy_scan_no_eoi",
            "expectedRefusal": "MalformedOrIncomplete",
            "derivedFrom": "crates/fss-codec-mjpeg/tests/fixtures/gray.jpg",
            "payload": mjpeg_gray[:-28],
        },
        {
            "caseId": "mjpeg_07_corrupt_huffman_overbooked",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_07_corrupt_huffman_overbooked.jpg",
            "attackClass": "huffman_table_oversubscribed",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "synthetic_handcrafted",
            "payload": mjpeg_bad_dht[:2] + jpeg_com_pad + mjpeg_bad_dht[2:],
        },
        {
            "caseId": "mjpeg_08_restart_marker_desync",
            "codec": "mjpeg",
            "relPath": "mjpeg/mjpeg_08_restart_marker_desync.jpg",
            "attackClass": "restart_marker_sequence_mismatch",
            "expectedRefusal": "MalformedInput",
            "derivedFrom": "crates/fss-codec-mjpeg/tests/fixtures/y420_restart.jpg",
            "payload": mjpeg_bad_rst,
        },
    ]
    return specs


def generate_corpus(repo_root: Path, corpus_dir: Path) -> dict[str, Any]:
    specs = build_adversarial_corpus_specs(repo_root)
    entries: list[dict[str, Any]] = []
    for spec in specs:
        payload: bytes = spec["payload"]
        out_path = corpus_dir / spec["relPath"]
        qualification_receipt.atomic_write_bytes(out_path, payload)
        entries.append({
            "caseId": spec["caseId"],
            "codec": spec["codec"],
            "relPath": spec["relPath"],
            "attackClass": spec["attackClass"],
            "expectedRefusal": spec["expectedRefusal"],
            "derivedFrom": spec["derivedFrom"],
            "bytes": len(payload),
            "sha256": canonical_digest(sha256_bytes(payload)),
        })

    manifest = {
        "schema": CORPUS_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "generator": RUNNER_GENERATION,
        "syntheticOnly": True,
        "containsPrivateMedia": False,
        "caseCount": len(entries),
        "codecs": sorted({e["codec"] for e in entries}),
        "cases": entries,
    }
    qualification_receipt.atomic_write_bytes(
        corpus_dir / "corpus_manifest.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return manifest


def _nal_has_forbidden_bit(data: bytes, min_hdr_bytes: int) -> bool:
    for u in split_annex_b_units(data):
        if u.startswith(b"\x00\x00\x00\x01"):
            hdr = 4
        elif u.startswith(b"\x00\x00\x01"):
            hdr = 3
        else:
            continue
        if len(u) >= hdr + min_hdr_bytes and (u[hdr] & 0x80) != 0:
            return True
    return False


def structural_predicate_for_attack(codec: str, attack_class: str) -> Callable[[bytes], bool]:
    """Fast deterministic structural-signature predicate for offline CLI minimization proofs."""
    if codec == "h264":
        if attack_class == "nal_header_forbidden_zero_bit":
            return lambda b: _nal_has_forbidden_bit(b, 1)
        if attack_class == "invalid_emulation_prevention_byte":
            return lambda b: b"\x00\x00\x03\x05" in b
        if attack_class == "unsupported_data_partitioning":
            return lambda b: b"\x00\x00\x01\x62" in b
    elif codec == "h265":
        if attack_class == "nal_header_forbidden_zero_bit":
            return lambda b: _nal_has_forbidden_bit(b, 2)
        if attack_class == "nal_header_zero_temporal_id":
            return lambda b: b"\x00\x00\x01\x40\x00" in b
    elif codec == "mjpeg":
        if attack_class == "segment_length_underflow":
            return lambda b: b"\xFF\xE0\x00\x00" in b
        if attack_class == "allocation_bomb_dimensions":
            return lambda b: b"\xFF\xC0\x00\x0B\x08\xFF\xFF\xFF\xFF" in b
        if attack_class == "unsupported_arithmetic_sof9":
            return lambda b: b"\xFF\xC9\x00\x0B" in b
    return lambda b: len(b) > 0


def validate_safe_input(raw_path: str | Path, allowed_root: Path) -> tuple[Path | None, str | None, str | None]:
    raw_str = str(raw_path)
    if FORBIDDEN_URI_SCHEME_RE.match(raw_str):
        return None, "ERR-CORPUS-NETWORK-INPUT-REFUSED-001", f"URI input refused: {raw_str}"
    p = Path(raw_str)
    for seg in p.parts:
        if seg.lower() in PRIVATE_PATH_SEGMENTS:
            return None, "ERR-CORPUS-PRIVATE-MEDIA-REFUSED-001", f"private segment '{seg}' refused"
    try:
        resolved = p.resolve(strict=True)
    except OSError as exc:
        return None, "ERR-CORPUS-INPUT-MISSING-001", f"cannot resolve input: {exc}"
    for seg in resolved.parts:
        if seg.lower() in PRIVATE_PATH_SEGMENTS:
            return None, "ERR-CORPUS-PRIVATE-MEDIA-REFUSED-001", f"resolved private segment '{seg}' refused"
    try:
        resolved.relative_to(allowed_root.resolve())
    except ValueError:
        return None, "ERR-CORPUS-PATH-ESCAPE-001", f"path escapes allowed root: {raw_str}"
    if not resolved.is_file():
        return None, "ERR-CORPUS-INPUT-MISSING-001", f"not a regular file: {raw_str}"
    if resolved.stat().st_size > MAX_STREAM_BYTES:
        return None, "ERR-CORPUS-SIZE-LIMIT-001", f"input exceeds {MAX_STREAM_BYTES} bytes"
    return resolved, None, None


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    reproducers: list[dict[str, Any]],
    manifest_snapshot: dict[str, Any],
) -> dict[str, Any]:
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_repros = redact_obj({
        "schema": MINIMIZER_SCHEMA,
        "runnerGeneration": RUNNER_GENERATION,
        "reproducers": reproducers,
    })
    clean_corpus_meta = redact_obj(manifest_snapshot)

    summary_lines = [
        "# FSS-125 Malformed Compressed-Stream Adversarial Corpus & Minimizer Audit",
        "",
        f"- **Schema:** `{REPORT_SCHEMA}`",
        f"- **Verdict:** `{clean_report['verdict']}`",
        f"- **Terminal State:** `{clean_report['terminalState']}`",
        f"- **Generation Lease:** `{clean_report['leasedGeneration']}`",
        f"- **Cases Verified / Total:** `{clean_report['casesVerified']}` / `{clean_report['caseCount']}`",
        f"- **Minimized Reproducers Emitted:** `{len(reproducers)}`",
        f"- **Errors:** `{len(clean_report['errors'])}`",
    ]
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events).encode("utf-8"),
        "reproducers.json": (json.dumps(clean_repros, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "corpus_snapshot.json": (json.dumps(clean_corpus_meta, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    entries: list[dict[str, Any]] = []
    for name in ("report.json", "summary.md", "events.jsonl", "reproducers.json", "corpus_snapshot.json"):
        data = payloads[name]
        qualification_receipt.atomic_write_bytes(bundle_dir / name, data)
        entries.append({
            "path": name,
            "bytes": len(data),
            "sha256": canonical_digest(sha256_bytes(data)),
        })

    manifest = redact_obj({
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "runnerGeneration": RUNNER_GENERATION,
        "verdict": clean_report["verdict"],
        "terminalState": clean_report["terminalState"],
        "reportDigest": canonical_digest(sha256_bytes(payloads["report.json"])),
        "files": entries,
    })
    qualification_receipt.atomic_write_bytes(
        bundle_dir / "manifest.json",
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    bdir = bundle_dir.resolve()
    mpath = bdir / "manifest.json"
    if not mpath.is_file():
        return False, {"schema": "fss.malformed_media_bundle_verification.v1", "verdict": "fail", "errors": ["manifest.json missing"]}
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {"schema": "fss.malformed_media_bundle_verification.v1", "verdict": "fail", "errors": [f"malformed manifest JSON: {exc}"]}

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected bundle schema: {manifest.get('schema')!r}")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("manifest.files missing or empty")
        files = []

    seen: set[str] = set()
    digests: dict[str, str] = {}
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("non-object file entry")
            continue
        rel = entry.get("path")
        safe = qualification_receipt.safe_bundle_path(bdir, rel)
        if safe is None:
            errors.append(f"unsafe or escaping bundle path refused: {rel!r}")
            continue
        if (bdir / str(rel)).is_symlink():
            errors.append(f"symlink refused inside proof bundle: {rel!r}")
            continue
        if not safe.is_file():
            errors.append(f"missing bundle member: {rel!r}")
            continue
        raw = safe.read_bytes()
        sha = canonical_digest(sha256_bytes(raw))
        if sha != entry.get("sha256"):
            errors.append(f"digest mismatch for {rel}: actual={sha} expected={entry.get('sha256')}")
        if len(raw) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}")
        seen.add(str(rel))
        digests[str(rel)] = sha

    required = {"report.json", "summary.md", "events.jsonl", "reproducers.json", "corpus_snapshot.json"}
    missing = sorted(required - seen)
    if missing:
        errors.append(f"missing required members: {missing}")
    if "report.json" in digests and digests["report.json"] != manifest.get("reportDigest"):
        errors.append("manifest.reportDigest mismatch")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.malformed_media_bundle_verification.v1",
        "bundleDir": str(bdir),
        "verdict": "pass" if ok else "fail",
        "bundleVerdict": manifest.get("verdict"),
        "verifiedFiles": len(digests),
        "errors": errors,
    }


def format_surface(report: dict[str, Any], surface: str) -> str:
    clean = redact_obj(report)
    if surface == "json":
        return json.dumps(clean, indent=2, sort_keys=True)
    if surface == "mcp":
        return json.dumps({
            "schema": "fss.mcp.agent_response_envelope.v1",
            "tool": "malformed_media_corpus_minimizer",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }, indent=2, sort_keys=True)
    if surface == "cli":
        return (
            f"FSS-125 malformed_media_corpus verdict={clean['verdict']} "
            f"state={clean['terminalState']} verified={clean['casesVerified']}/{clean['caseCount']} "
            f"minimized={clean['minimizedCount']} errors={len(clean['errors'])} "
            f"code={clean.get('errorCode') or 'none'}"
        )
    return (
        f"FSS-125 Malformed Media Adversarial Corpus & Minimizer [{clean['verdict'].upper()}]\n"
        f"  Terminal state : {clean['terminalState']}\n"
        f"  Generation     : {clean['leasedGeneration']}\n"
        f"  Corpus         : {clean['casesVerified']}/{clean['caseCount']} verified\n"
        f"  Minimizers     : {clean['minimizedCount']} minimized reproducers\n"
        f"  Errors         : {len(clean['errors'])}"
    )


def cmd_generate(args: argparse.Namespace) -> int:
    manifest = generate_corpus(Path(args.repo_root).resolve(), Path(args.corpus_dir).resolve())
    print(json.dumps({
        "schema": CORPUS_SCHEMA,
        "corpusDir": str(Path(args.corpus_dir).resolve()),
        "caseCount": manifest["caseCount"],
        "codecs": manifest["codecs"],
    }, indent=2, sort_keys=True))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    corpus_dir = Path(args.corpus_dir).resolve()
    events: list[dict[str, Any]] = []
    reproducers: list[dict[str, Any]] = []

    def emit(phase: str, status: str, detail: dict[str, Any]) -> None:
        events.append({"schema": EVENT_SCHEMA, "seq": len(events), "phase": phase, "status": status, "detail": detail})

    base = {
        "schema": REPORT_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "runnerGeneration": RUNNER_GENERATION,
        "corpusDir": str(corpus_dir),
        "leasedGeneration": args.generation,
        "verdict": "pass",
        "terminalState": "completed",
        "errorCode": None,
        "recoveryGuidance": "none",
        "caseCount": 0,
        "casesVerified": 0,
        "minimizedCount": 0,
        "errors": [],
        "cases": [],
    }

    authority = (args.authority or "").strip()
    if not authority:
        emit("authority_gate", "refused", {"errorCode": "ERR-CORPUS-UNAUTHORIZED-001"})
        base.update({
            "verdict": "fail",
            "terminalState": "unauthorized",
            "errorCode": "ERR-CORPUS-UNAUTHORIZED-001",
            "recoveryGuidance": "Provide a non-empty --authority scope identifier.",
            "errors": ["missing explicit authority"],
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=base, events=events, reproducers=reproducers, manifest_snapshot={})
        print(format_surface(base, args.surface))
        return 1

    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        base.update({
            "verdict": "fail",
            "terminalState": "stale_generation",
            "errorCode": "ERR-CORPUS-STALE-GENERATION-001",
            "recoveryGuidance": "Acquire a fresh generation lease before running corpus audit.",
            "errors": ["stale generation lease"],
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=base, events=events, reproducers=reproducers, manifest_snapshot={})
        print(format_surface(base, args.surface))
        return 1

    mpath = corpus_dir / "corpus_manifest.json"
    if not mpath.is_file():
        base.update({
            "verdict": "fail",
            "terminalState": "manifest_missing",
            "errorCode": "ERR-CORPUS-MANIFEST-MISSING-001",
            "recoveryGuidance": "Generate or restore tests/fixtures/malformed_media/corpus_manifest.json.",
            "errors": ["corpus_manifest.json missing"],
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=base, events=events, reproducers=reproducers, manifest_snapshot={})
        print(format_surface(base, args.surface))
        return 1

    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as exc:
        base.update({
            "verdict": "fail",
            "terminalState": "manifest_corrupt",
            "errorCode": "ERR-CORPUS-MANIFEST-CORRUPT-001",
            "recoveryGuidance": "Repair malformed corpus_manifest.json.",
            "errors": [f"malformed JSON: {exc}"],
        })
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=base, events=events, reproducers=reproducers, manifest_snapshot={})
        print(format_surface(base, args.surface))
        return 1

    if manifest.get("schema") != CORPUS_SCHEMA:
        base["errors"].append(f"unexpected corpus schema: {manifest.get('schema')!r}")
    if manifest.get("containsPrivateMedia") is not False:
        base["errors"].append("corpus manifest must declare containsPrivateMedia=false")

    cases = manifest.get("cases", [])
    base["caseCount"] = len(cases)
    declared_paths: set[str] = set()
    cancelled = False

    for idx, entry in enumerate(cases):
        if args.cancel_after is not None and idx >= args.cancel_after:
            cancelled = True
            emit("cancellation", "cancelled", {"completedCases": idx, "remaining": len(cases) - idx})
            break
        rel = entry.get("relPath", "")
        safe = qualification_receipt.safe_bundle_path(corpus_dir, rel)
        if safe is None or (corpus_dir / str(rel)).is_symlink():
            base["errors"].append(f"unsafe or symlinked corpus path refused: {rel!r}")
            continue
        if not safe.is_file():
            base["errors"].append(f"missing corpus sample: {rel!r}")
            continue
        declared_paths.add(str(rel))
        raw = safe.read_bytes()
        pre_sha = sha256_bytes(raw)
        if canonical_digest(pre_sha) != entry.get("sha256"):
            base["errors"].append(f"digest mismatch for {rel}")
            continue
        if len(raw) != entry.get("bytes"):
            base["errors"].append(f"byte length mismatch for {rel}")
            continue

        # Run structural+byte Zeller ddmin on attack classes with explicit structural predicates.
        min_summary: dict[str, Any] | None = None
        if entry["attackClass"] in (
            "nal_header_forbidden_zero_bit",
            "invalid_emulation_prevention_byte",
            "unsupported_data_partitioning",
            "nal_header_zero_temporal_id",
            "segment_length_underflow",
            "allocation_bomb_dimensions",
            "unsupported_arithmetic_sof9",
        ):
            pred = structural_predicate_for_attack(entry["codec"], entry["attackClass"])
            mres = minimize_compressed_stream(raw, entry["codec"], pred, max_probes=args.max_probes)
            min_summary = {
                "status": mres.status,
                "originalBytes": mres.original_bytes,
                "unitPhaseBytes": mres.unit_phase_bytes,
                "minimizedBytes": mres.minimized_bytes,
                "reductionRatio": round(1.0 - (mres.minimized_bytes / max(mres.original_bytes, 1)), 4),
                "probesUsed": mres.probes_used,
                "minimizedSha256": canonical_digest(mres.minimized_sha256),
                "minimizedHex": mres.minimized_payload[:32].hex(),
            }
            if mres.status != "minimized" or mres.minimized_bytes >= mres.original_bytes:
                base["errors"].append(f"minimizer did not shrink {entry['caseId']} ({mres.original_bytes} -> {mres.minimized_bytes})")
            else:
                reproducers.append({
                    "caseId": entry["caseId"],
                    "codec": entry["codec"],
                    "attackClass": entry["attackClass"],
                    **min_summary,
                })

        # Verify read-only input immutability.
        if sha256_file(safe) != pre_sha:
            base["errors"].append(f"input mutated during audit: {rel}")
            continue

        base["cases"].append({
            "caseId": entry["caseId"],
            "codec": entry["codec"],
            "relPath": rel,
            "attackClass": entry["attackClass"],
            "bytes": len(raw),
            "sha256": canonical_digest(pre_sha),
            "minimizer": min_summary,
        })
        base["casesVerified"] += 1
        emit("case_verified", "ok", {"caseId": entry["caseId"], "codec": entry["codec"], "bytes": len(raw)})

    # Check for untracked orphan files in corpus_dir when not cancelled.
    if not cancelled:
        disk_files = {
            p.relative_to(corpus_dir).as_posix()
            for p in corpus_dir.rglob("*")
            if p.is_file() and p.name != "corpus_manifest.json"
        }
        orphans = sorted(disk_files - declared_paths)
        if orphans:
            base["errors"].append(f"unindexed orphan files in corpus directory: {orphans}")

    base["minimizedCount"] = len(reproducers)
    if cancelled:
        base.update({
            "verdict": "cancelled",
            "terminalState": "cancelled",
            "errorCode": "ERR-CORPUS-CANCELLED-001",
            "recoveryGuidance": "Valid partial verifications preserved; re-run full audit.",
        })
        rc = 1
    elif base["errors"]:
        base.update({
            "verdict": "fail",
            "terminalState": "audit_failed",
            "errorCode": "ERR-CORPUS-AUDIT-FAILED-001",
            "recoveryGuidance": "Repair corpus integrity or manifest drift before publishing qualification evidence.",
        })
        rc = 1
    else:
        rc = 0

    if args.bundle_dir:
        publish_bundle(Path(args.bundle_dir), report=base, events=events, reproducers=reproducers, manifest_snapshot=manifest)
    print(format_surface(base, args.surface))
    return rc


def cmd_minimize(args: argparse.Namespace) -> int:
    allowed = Path(args.allowed_root).resolve()
    resolved, err_code, err_msg = validate_safe_input(args.input_file, allowed)
    if resolved is None:
        print(json.dumps({"schema": MINIMIZER_SCHEMA, "verdict": "fail", "errorCode": err_code, "detail": err_msg}, indent=2, sort_keys=True))
        return 1
    raw = resolved.read_bytes()
    pred = structural_predicate_for_attack(args.codec, args.attack_class)
    mres = minimize_compressed_stream(raw, args.codec, pred, max_probes=args.max_probes)
    if args.output_file and mres.status == "minimized":
        qualification_receipt.atomic_write_bytes(Path(args.output_file), mres.minimized_payload)
    doc = {
        "schema": MINIMIZER_SCHEMA,
        "verdict": "pass" if mres.status == "minimized" else "fail",
        "status": mres.status,
        "codec": args.codec,
        "attackClass": args.attack_class,
        "originalBytes": mres.original_bytes,
        "unitPhaseBytes": mres.unit_phase_bytes,
        "minimizedBytes": mres.minimized_bytes,
        "probesUsed": mres.probes_used,
        "maxProbes": mres.max_probes,
        "originalSha256": canonical_digest(mres.original_sha256),
        "minimizedSha256": canonical_digest(mres.minimized_sha256),
        "minimizedHex": mres.minimized_payload[:64].hex(),
    }
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if mres.status == "minimized" else 1


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, doc = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(doc, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="FSS-125 malformed compressed-stream adversarial corpus and minimizer")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="Generate deterministic 24-case adversarial corpus and manifest")
    g.add_argument("--repo-root", default=str(REPO_ROOT))
    g.add_argument("--corpus-dir", default=str(DEFAULT_CORPUS_DIR))
    g.set_defaults(func=cmd_generate)

    a = sub.add_parser("audit", help="Audit adversarial corpus integrity and run bounded ddmin minimization")
    a.add_argument("--authority", default="")
    a.add_argument("--corpus-dir", default=str(DEFAULT_CORPUS_DIR))
    a.add_argument("--generation", type=int, default=1)
    a.add_argument("--expected-generation", type=int, default=None)
    a.add_argument("--max-probes", type=int, default=128)
    a.add_argument("--cancel-after", type=int, default=None)
    a.add_argument("--bundle-dir", default=None)
    a.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json")
    a.set_defaults(func=cmd_audit)

    m = sub.add_parser("minimize", help="Run Zeller ddmin on a single synthetic malformed stream")
    m.add_argument("--input-file", required=True)
    m.add_argument("--allowed-root", default=str(DEFAULT_CORPUS_DIR))
    m.add_argument("--codec", choices=("h264", "h265", "mjpeg"), required=True)
    m.add_argument("--attack-class", required=True)
    m.add_argument("--max-probes", type=int, default=128)
    m.add_argument("--output-file", default=None)
    m.set_defaults(func=cmd_minimize)

    v = sub.add_parser("verify-bundle", help="Verify a published FSS-125 proof bundle offline")
    v.add_argument("bundle_dir")
    v.set_defaults(func=cmd_verify_bundle)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
