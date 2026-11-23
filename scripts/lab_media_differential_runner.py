#!/usr/bin/env python3
"""FSS-118 (fss-x4a.12.17): Sealed FFmpeg/ffprobe lab-only media differential runner.

STRICT LABORATORY QUARANTINE (ADR-0010 / DEP-LAB-001 / INV-010 / FSS-024):
  - OFFLINE laboratory differential comparator ONLY.
  - NEVER ships in the pure-Rust production closure, NEVER grants production or
    source-evidence authority, and NEVER enters effect paths.
  - Every oracle digest carries explicit laboratory taint (`lab:sha256:...`),
    `provenanceClass = "laboratory_oracle"`, `taintMarker = "lab:tainted:untrusted_comparator"`,
    `mayClaimProductionAuthority = false`, `mayClaimSourceEvidence = false`.
  - Every `ffmpeg` / `ffprobe` subprocess runs in a sealed environment
    (`PATH`, `LC_ALL=C`, `LANG=C`, `TZ=UTC` only), in its own process group
    (`start_new_session=True`) reaped with SIGKILL on timeout/cancel (zero orphans),
    with `-protocol_whitelist file,pipe` (zero network sockets) and hard byte/wall limits.
  - Missing `ffmpeg` or `ffprobe` exits 2 with honest `verdict = "unexercised"` and
    `classification = "oracle_unavailable"` (NEVER fabricates a pass).
  - Production-closure absence is cross-checked on every run via
    `scripts/lab_oracle_absence.py` and `scripts/foreign_model_runtime_absence.py`.
  - Publishes 6 secret-redacted bundle files root-last via `qualification_receipt.atomic_write_bytes`
    and verifies bundles offline via `verify-bundle` using `qualification_receipt.safe_bundle_path`.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import qualification_receipt  # noqa: E402

SCHEMA = "fss.lab_media_differential_report.v1"
BUNDLE_SCHEMA = "fss.lab_media_differential_bundle.v1"
REPRODUCER_SCHEMA = "fss.lab_media_differential_reproducers.v1"
ENV_SCHEMA = "fss.lab_media_oracle_environment.v1"
EVENT_SCHEMA = "fss.lab_media_differential_event.v1"

PROVENANCE_CLASS = "laboratory_oracle"
TAINT_MARKER = "lab:tainted:untrusted_comparator"
RUNNER_GENERATION = "fss-lab-media-differential-runner:v1"
CONTRACT_BASIS = {
    "requirementId": "FSS-118",
    "beadId": "fss-x4a.12.17",
    "adr": "ADR-0010",
    "dependencyClass": "DEP-LAB-001",
    "qualificationLanes": ["QL-MEDIA-001", "TEST-MEDIA-MALFORMED-001", "GATE-040"],
    "invariants": ["INV-003", "INV-010", "INV-032", "INV-040", "INV-041", "INV-043", "INV-049"],
}

# ADR-0010 5-way conformance accounting categories.
CONFORMANCE_CLASSES = (
    "agreement",
    "divergence",
    "error_only_agreement",
    "unexercised",
    "intentional_unsupported",
)

# Admitted pure-Rust codec profile / pixel-format subsets.
ADMITTED_H264_PROFILES = frozenset({"Constrained Baseline", "Baseline", "Main", "High"})
ADMITTED_H264_PIX_FMTS = frozenset({"yuv420p", "yuvj420p"})
ADMITTED_H265_PROFILES = frozenset({"Main"})
ADMITTED_H265_PIX_FMTS = frozenset({"yuv420p", "yuvj420p"})
ADMITTED_MJPEG_CODECS = frozenset({"mjpeg"})

# Hard ceilings for bounded sealed subprocess execution.
DEFAULT_TIMEOUT_SEC = 15.0
DEFAULT_MAX_STDOUT_BYTES = 16 * 1024 * 1024  # 16 MiB raw luma / framehash ceiling
DEFAULT_MAX_STDERR_BYTES = 256 * 1024        # 256 KiB bounded stderr excerpt
DEFAULT_MAX_TOTAL_INPUT_BYTES = 64 * 1024 * 1024
MAX_EXCERPT_CHARS = 512

# Refused URL / protocol schemes and private-media path markers.
FORBIDDEN_URI_SCHEME_RE = re.compile(
    r"^(?:https?|rtsps?|rtmps?|tcp|udp|rtp|srt|ftp|sftp|file|concat|subfile|crypto|data|pipe):",
    re.IGNORECASE,
)
PRIVATE_PATH_SEGMENTS = frozenset({
    "secrets",
    "credentials",
    "captures",
    "private",
    "camera_footage",
    "raw_captures",
    ".env",
})

# Secret-redaction patterns applied across all 6 bundle files before hashing/publishing.
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(?:sk|pk)_[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*([:=])\s*([^\s\"',;{}]+)"), r"\1\2[REDACTED]"),
)

# Representative cross-codec smoke set exercising every admitted/unsupported/malformed family.
SMOKE_H264_NAMES = (
    "i_qcif_qp28",
    "m_b_pyramid_ref3",
    "h_8x8dct_b",
    "unsupported_high422",
)
SMOKE_H265_NAMES = (
    "i_64x64_ctu32_qp30",
    "b_qcif_pyramid",
    "tiles_motion",
    "unsupported_main10",
    "unsupported_422",
    "unsupported_rext_main_intra",
)
SMOKE_MJPEG_PROG_NAMES = (
    "gray_17x19_rst0",
    "420_37x29_rst2",
)
SMOKE_MJPEG_RTP_NAMES = (
    "420_40x32_q31_rst2",
)

BUNDLE_FILES = (
    "report.json",
    "summary.md",
    "events.jsonl",
    "reproducers.json",
    "oracle_environment.json",
    "manifest.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def lab_digest(hex_digest: str) -> str:
    return f"lab:sha256:{hex_digest}"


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


def _sealed_env(extra_bin_dirs: tuple[Path, ...] = ()) -> dict[str, str]:
    base_dirs = ["/usr/local/bin", "/usr/bin", "/bin"]
    seen: list[str] = []
    for d in (*[str(p) for p in extra_bin_dirs], *base_dirs):
        if d and d not in seen:
            seen.append(d)
    return {
        "PATH": os.pathsep.join(seen),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }


def _reap_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate an entire child process group and reap it cleanly (zero orphans)."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass


@dataclass
class SubprocessResult:
    argv: list[str]
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    output_limit_exceeded: bool
    duration_ms: int
    orphan_processes: int


def run_sealed_subprocess(
    argv: list[str],
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    max_stdout_bytes: int = DEFAULT_MAX_STDOUT_BYTES,
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
    cwd: Path | None = None,
    extra_bin_dirs: tuple[Path, ...] = (),
) -> SubprocessResult:
    """Run an offline lab binary in a sealed process group with strict bounds and reap."""
    t0 = time.monotonic()
    env = _sealed_env(extra_bin_dirs)
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd) if cwd else None,
        env=env,
        start_new_session=True,
    )
    timed_out = False
    output_limit_exceeded = False
    stdout_bytes = b""
    stderr_bytes = b""
    try:
        stdout_bytes, stderr_bytes = proc.communicate(timeout=timeout_sec)
        if len(stdout_bytes) > max_stdout_bytes or len(stderr_bytes) > max_stderr_bytes:
            output_limit_exceeded = True
            stdout_bytes = stdout_bytes[:max_stdout_bytes]
            stderr_bytes = stderr_bytes[:max_stderr_bytes]
    except subprocess.TimeoutExpired:
        timed_out = True
        _reap_process_group(proc)
        try:
            rem_out, rem_err = proc.communicate(timeout=1.0)
            stdout_bytes = (rem_out or b"")[:max_stdout_bytes]
            stderr_bytes = (rem_err or b"")[:max_stderr_bytes]
        except Exception:
            pass
    except BaseException:
        _reap_process_group(proc)
        raise

    # Verify process exited cleanly (poll() is non-None).
    orphan_count = 0
    if proc.poll() is None:
        _reap_process_group(proc)
        if proc.poll() is None:
            orphan_count = 1

    dur_ms = int((time.monotonic() - t0) * 1000)
    return SubprocessResult(
        argv=argv,
        exit_code=proc.returncode,
        stdout=stdout_bytes,
        stderr=stderr_bytes,
        timed_out=timed_out,
        output_limit_exceeded=output_limit_exceeded,
        duration_ms=dur_ms,
        orphan_processes=orphan_count,
    )


def validate_fixture_path(raw_path: str | Path, allowed_roots: tuple[Path, ...]) -> tuple[Path | None, str | None, str | None]:
    """Validate that a fixture input is a local synthetic file inside allowed_roots.

    Returns (resolved_path, error_code, error_message).
    """
    raw_str = str(raw_path)
    if FORBIDDEN_URI_SCHEME_RE.match(raw_str):
        return (
            None,
            "ERR-LAB-MEDIA-NETWORK-INPUT-REFUSED-001",
            f"network or URI-scheme input is refused in sealed offline lab runner: {raw_str}",
        )
    p = Path(raw_str)
    # Check raw segments for explicit private/secret media indicators before resolve.
    for seg in p.parts:
        if seg.lower() in PRIVATE_PATH_SEGMENTS:
            return (
                None,
                "ERR-LAB-MEDIA-PRIVATE-MEDIA-REFUSED-001",
                f"private or credential-bearing path segment '{seg}' is refused by synthetic-fixture policy",
            )
    try:
        resolved = p.resolve(strict=True)
    except OSError as exc:
        return (
            None,
            "ERR-LAB-MEDIA-FIXTURE-MISSING-001",
            f"fixture path does not exist or cannot be resolved: {raw_str} ({exc})",
        )
    for seg in resolved.parts:
        if seg.lower() in PRIVATE_PATH_SEGMENTS:
            return (
                None,
                "ERR-LAB-MEDIA-PRIVATE-MEDIA-REFUSED-001",
                f"resolved fixture path enters refused private segment '{seg}'",
            )
    if not resolved.is_file():
        return (
            None,
            "ERR-LAB-MEDIA-FIXTURE-MISSING-001",
            f"fixture path is not a regular file: {resolved}",
        )
    for root in allowed_roots:
        r_root = root.resolve()
        try:
            resolved.relative_to(r_root)
            return resolved, None, None
        except ValueError:
            continue
    return (
        None,
        "ERR-LAB-MEDIA-PATH-ESCAPE-001",
        f"fixture path escapes allowed synthetic fixture roots: {raw_str}",
    )


def resolve_oracle_binary(override: str | None, default_name: str) -> tuple[Path | None, str | None]:
    """Resolve and verify an executable lab oracle binary without invoking shells."""
    cand = override if override is not None else shutil.which(default_name)
    if not cand:
        return None, f"{default_name} binary not found in PATH"
    p = Path(cand)
    if not p.is_file() or not os.access(p, os.X_OK):
        return None, f"{default_name} path is missing or not executable: {cand}"
    return p.resolve(), None


def probe_oracle_version(binary: Path, timeout_sec: float = 5.0) -> tuple[str | None, str | None]:
    res = run_sealed_subprocess(
        [str(binary), "-version"],
        timeout_sec=timeout_sec,
        max_stdout_bytes=64 * 1024,
        max_stderr_bytes=64 * 1024,
        extra_bin_dirs=(binary.parent,),
    )
    if res.timed_out or res.exit_code != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()[:MAX_EXCERPT_CHARS]
        return None, f"{binary.name} -version failed (exit={res.exit_code}, timed_out={res.timed_out}): {err}"
    first_line = res.stdout.decode("utf-8", errors="replace").splitlines()
    return (first_line[0].strip() if first_line else "unknown"), None


def run_production_absence_checks(repo_root: Path, timeout_sec: float = 60.0) -> dict[str, Any]:
    """Run repo production-absence harnesses concurrently proving lab oracles do not leak into production."""
    specs = (
        ("lab_oracle_absence", "scripts/lab_oracle_absence.py"),
        ("foreign_model_runtime_absence", "scripts/foreign_model_runtime_absence.py"),
    )

    def _run_one(name: str, rel: str) -> tuple[str, dict[str, Any], bool]:
        script = repo_root / rel
        if not script.is_file():
            return (
                name,
                {
                    "script": rel,
                    "ok": False,
                    "exitCode": None,
                    "reason": f"required absence harness missing: {rel}",
                },
                False,
            )
        res = run_sealed_subprocess(
            [sys.executable, str(script)],
            timeout_sec=timeout_sec,
            max_stdout_bytes=512 * 1024,
            max_stderr_bytes=256 * 1024,
            cwd=repo_root,
        )
        ok = (not res.timed_out) and (res.exit_code == 0) and (res.orphan_processes == 0)
        return (
            name,
            {
                "script": rel,
                "ok": ok,
                "exitCode": res.exit_code,
                "timedOut": res.timed_out,
                "durationMs": res.duration_ms,
                "stdoutDigest": canonical_digest(sha256_bytes(res.stdout)),
                "stderrExcerpt": redact_text(res.stderr.decode("utf-8", errors="replace")[:MAX_EXCERPT_CHARS]),
            },
            ok,
        )

    checks: dict[str, Any] = {}
    all_ok = True
    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_run_one, name, rel) for name, rel in specs]
        for fut in futs:
            name, rec, ok = fut.result()
            checks[name] = rec
            if not ok:
                all_ok = False
    return {"ok": all_ok, "checks": checks}


def parse_committed_framehash(path: Path) -> tuple[str | None, list[dict[str, Any]]]:
    """Parse sibling .sha256 committed oracle file (frame_index byte_count sha256)."""
    oracle_header: str | None = None
    frames: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            if oracle_header is None:
                oracle_header = line.lstrip("#").strip()
            continue
        parts = line.split()
        if len(parts) != 3:
            raise ValueError(f"malformed committed oracle line in {path}: {line!r}")
        idx = int(parts[0])
        size = int(parts[1])
        digest = parts[2].lower()
        if len(digest) != 64 or not all(c in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid sha256 digest in {path}: {digest!r}")
        frames.append({"index": idx, "bytes": size, "sha256": digest})
    return oracle_header, frames


def parse_ffmpeg_framehash(stdout_bytes: bytes) -> list[dict[str, Any]]:
    """Parse `ffmpeg -f framehash -hash sha256 -` output lines."""
    frames: list[dict[str, Any]] = []
    for raw in stdout_bytes.decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 6:
            raise ValueError(f"unexpected ffmpeg framehash row: {line!r}")
        frames.append({
            "index": len(frames),
            "stream": int(parts[0]),
            "dts": parts[1],
            "pts": parts[2],
            "duration": parts[3],
            "bytes": int(parts[4]),
            "sha256": parts[5].lower(),
        })
    return frames


def ffprobe_stream(
    ffprobe_bin: Path,
    stream_path: Path,
    *,
    timeout_sec: float,
) -> tuple[dict[str, Any] | None, SubprocessResult]:
    argv = [
        str(ffprobe_bin),
        "-hide_banner",
        "-loglevel",
        "error",
        "-protocol_whitelist",
        "file,pipe",
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
        "-count_packets",
        str(stream_path),
    ]
    res = run_sealed_subprocess(
        argv,
        timeout_sec=timeout_sec,
        max_stdout_bytes=2 * 1024 * 1024,
        max_stderr_bytes=DEFAULT_MAX_STDERR_BYTES,
        extra_bin_dirs=(ffprobe_bin.parent,),
    )
    if res.timed_out or res.output_limit_exceeded or res.exit_code != 0:
        return None, res
    try:
        doc = json.loads(res.stdout.decode("utf-8"))
    except ValueError:
        return None, res
    streams = doc.get("streams") or []
    v_stream = next((s for s in streams if s.get("codec_type") == "video"), streams[0] if streams else None)
    if not isinstance(v_stream, dict):
        return None, res
    summary = {
        "codecName": v_stream.get("codec_name"),
        "profile": v_stream.get("profile"),
        "pixFmt": v_stream.get("pix_fmt"),
        "width": v_stream.get("width"),
        "height": v_stream.get("height"),
        "codedWidth": v_stream.get("coded_width"),
        "codedHeight": v_stream.get("coded_height"),
        "nbReadPackets": int(v_stream["nb_read_packets"]) if str(v_stream.get("nb_read_packets", "")).isdigit() else None,
        "formatName": (doc.get("format") or {}).get("format_name"),
    }
    return summary, res


def ffmpeg_decode_framehash(
    ffmpeg_bin: Path,
    stream_path: Path,
    *,
    timeout_sec: float,
    strict_errors: bool = False,
) -> tuple[list[dict[str, Any]] | None, SubprocessResult]:
    argv = [
        str(ffmpeg_bin),
        "-nostdin",
        "-hide_banner",
        "-loglevel",
        "error",
        "-threads",
        "1",
        "-protocol_whitelist",
        "file,pipe",
    ]
    if strict_errors:
        argv += ["-xerror", "-err_detect", "explode"]
    argv += [
        "-i",
        str(stream_path),
        "-fps_mode",
        "passthrough",
        "-c:v",
        "rawvideo",
        "-pix_fmt",
        "yuv420p",
        "-f",
        "framehash",
        "-hash",
        "sha256",
        "-",
    ]
    res = run_sealed_subprocess(
        argv,
        timeout_sec=timeout_sec,
        max_stdout_bytes=4 * 1024 * 1024,
        max_stderr_bytes=DEFAULT_MAX_STDERR_BYTES,
        extra_bin_dirs=(ffmpeg_bin.parent,),
    )
    if res.timed_out or res.output_limit_exceeded or res.exit_code != 0:
        return None, res
    try:
        return parse_ffmpeg_framehash(res.stdout), res
    except ValueError:
        return None, res


def ffmpeg_decode_mjpeg_luma(
    ffmpeg_bin: Path,
    jpeg_path: Path,
    *,
    timeout_sec: float,
    max_stdout_bytes: int = DEFAULT_MAX_STDOUT_BYTES,
    strict_errors: bool = False,
) -> tuple[bytes | None, SubprocessResult]:
    argv = [
        str(ffmpeg_bin),
        "-nostdin",
        "-hide_banner",
        "-loglevel",
        "error",
        "-threads",
        "1",
        "-protocol_whitelist",
        "file,pipe",
    ]
    if strict_errors:
        argv += ["-xerror", "-err_detect", "explode"]
    argv += [
        "-i",
        str(jpeg_path),
        "-c:v",
        "rawvideo",
        "-pix_fmt",
        "gray",
        "-f",
        "rawvideo",
        "-",
    ]
    res = run_sealed_subprocess(
        argv,
        timeout_sec=timeout_sec,
        max_stdout_bytes=max_stdout_bytes,
        max_stderr_bytes=DEFAULT_MAX_STDERR_BYTES,
        extra_bin_dirs=(ffmpeg_bin.parent,),
    )
    if res.timed_out or res.output_limit_exceeded or res.exit_code != 0:
        return None, res
    return res.stdout, res


def minimize_failure_payload(
    raw: bytes,
    predicate,
    *,
    max_probes: int = 12,
) -> tuple[bytes, int]:
    """Bounded ddmin-style prefix/chunk minimizer for failing lab media payloads."""
    if not raw or not predicate(raw):
        return raw, 0
    best = raw
    probes = 0
    # First try binary-search prefix shrinking (captures truncated/header failures quickly).
    lo = 1
    hi = len(best)
    while lo < hi and probes < max_probes:
        mid = (lo + hi) // 2
        cand = best[:mid]
        probes += 1
        if predicate(cand):
            best = cand
            hi = mid
        else:
            lo = mid + 1
    return best, probes


@dataclass
class CorpusCase:
    case_id: str
    codec: str               # "h264" | "h265" | "mjpeg"
    kind: str                # "admitted" | "unsupported" | "malformed"
    stream_path: Path
    oracle_path: Path | None
    expected_meta: dict[str, Any]


def discover_corpus(
    repo_root: Path,
    *,
    scope: str,
    codecs: frozenset[str],
    malformed_dir: Path | None,
) -> list[CorpusCase]:
    cases: list[CorpusCase] = []

    if "h264" in codecs:
        h264_dir = repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "decode"
        if h264_dir.is_dir():
            for stream in sorted(h264_dir.glob("*.h264")):
                name = stream.stem
                if scope == "smoke" and name not in SMOKE_H264_NAMES:
                    continue
                if name.startswith("unsupported_"):
                    cases.append(CorpusCase(
                        case_id=f"h264:{name}",
                        codec="h264",
                        kind="unsupported",
                        stream_path=stream,
                        oracle_path=None,
                        expected_meta={"expectUnsupported": True},
                    ))
                else:
                    oracle = h264_dir / f"{name}.sha256"
                    cases.append(CorpusCase(
                        case_id=f"h264:{name}",
                        codec="h264",
                        kind="admitted",
                        stream_path=stream,
                        oracle_path=oracle if oracle.is_file() else None,
                        expected_meta={"expectAdmitted": True},
                    ))
            if scope == "full":
                base_i64 = repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "baseline_i64.h264"
                base_sha = h264_dir / "baseline_i64.sha256"
                if base_i64.is_file() and base_sha.is_file():
                    cases.append(CorpusCase(
                        case_id="h264:baseline_i64",
                        codec="h264",
                        kind="admitted",
                        stream_path=base_i64,
                        oracle_path=base_sha,
                        expected_meta={"expectAdmitted": True},
                    ))

    if "h265" in codecs:
        h265_dir = repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures" / "decode"
        if h265_dir.is_dir():
            for stream in sorted(h265_dir.glob("*.h265")):
                name = stream.stem
                if scope == "smoke" and name not in SMOKE_H265_NAMES:
                    continue
                if name.startswith("unsupported_"):
                    cases.append(CorpusCase(
                        case_id=f"h265:{name}",
                        codec="h265",
                        kind="unsupported",
                        stream_path=stream,
                        oracle_path=None,
                        expected_meta={"expectUnsupported": True},
                    ))
                else:
                    oracle = h265_dir / f"{name}.sha256"
                    cases.append(CorpusCase(
                        case_id=f"h265:{name}",
                        codec="h265",
                        kind="admitted",
                        stream_path=stream,
                        oracle_path=oracle if oracle.is_file() else None,
                        expected_meta={"expectAdmitted": True},
                    ))

    if "mjpeg" in codecs:
        prog_dir = repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "progressive_jpeg"
        prog_manifest = prog_dir / "manifest.json"
        if prog_manifest.is_file():
            doc = json.loads(prog_manifest.read_text(encoding="utf-8"))
            for item in doc.get("cases", []):
                name = item["name"]
                if scope == "smoke" and name not in SMOKE_MJPEG_PROG_NAMES:
                    continue
                luma_path = prog_dir / item["luma"]["file"]
                for variant in ("baseline", "progressive"):
                    v_info = item[variant]
                    cases.append(CorpusCase(
                        case_id=f"mjpeg:progressive_jpeg:{name}:{variant}",
                        codec="mjpeg",
                        kind="admitted",
                        stream_path=prog_dir / v_info["file"],
                        oracle_path=luma_path,
                        expected_meta={
                            "width": item["width"],
                            "height": item["height"],
                            "variant": variant,
                            "expectedInputSha256": v_info["sha256"],
                            "expectedLumaSha256": item["luma"]["sha256"],
                        },
                    ))
        rtp_dir = repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "rtp_jpeg"
        rtp_manifest = rtp_dir / "manifest.json"
        if rtp_manifest.is_file():
            doc = json.loads(rtp_manifest.read_text(encoding="utf-8"))
            for item in doc.get("cases", []):
                name = item["name"]
                if scope == "smoke" and name not in SMOKE_MJPEG_RTP_NAMES:
                    continue
                cases.append(CorpusCase(
                    case_id=f"mjpeg:rtp_jpeg:{name}",
                    codec="mjpeg",
                    kind="admitted",
                    stream_path=rtp_dir / item["jpeg"]["file"],
                    oracle_path=rtp_dir / item["luma"]["file"],
                    expected_meta={
                        "width": item["width"],
                        "height": item["height"],
                        "variant": "rtp_jpeg",
                        "expectedInputSha256": item["jpeg"]["sha256"],
                        "expectedLumaSha256": item["luma"]["sha256"],
                    },
                ))

    # Deterministic hostile/malformed probes built from checked-in synthetic fixtures inside
    # a dedicated ephemeral temp directory (never mutating repository files).
    if malformed_dir is not None:
        if "h264" in codecs:
            src = repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures" / "decode" / "i_qcif_qp28.h264"
            if src.is_file():
                bad = malformed_dir / "malformed_corrupt_h264.h264"
                raw = src.read_bytes()
                # Corrupt SPS & slice payload after start code so strict decode MUST fail.
                corrupt = raw[:8] + bytes((b ^ 0xFF) for b in raw[8:72])
                bad.write_bytes(corrupt)
                cases.append(CorpusCase(
                    case_id="malformed:h264:corrupt_sps_slice",
                    codec="h264",
                    kind="malformed",
                    stream_path=bad,
                    oracle_path=None,
                    expected_meta={"expectOracleError": True, "derivedFrom": "i_qcif_qp28.h264"},
                ))
        if "h265" in codecs:
            src = repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures" / "decode" / "tiles_motion.h265"
            if src.is_file():
                bad = malformed_dir / "malformed_corrupt_h265.h265"
                raw = src.read_bytes()
                corrupt = raw[:8] + bytes((b ^ 0xA5) for b in raw[8:72])
                bad.write_bytes(corrupt)
                cases.append(CorpusCase(
                    case_id="malformed:h265:corrupt_vps_slice",
                    codec="h265",
                    kind="malformed",
                    stream_path=bad,
                    oracle_path=None,
                    expected_meta={"expectOracleError": True, "derivedFrom": "tiles_motion.h265"},
                ))
        if "mjpeg" in codecs:
            src = repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures" / "progressive_jpeg" / "gray_17x19_rst0.baseline.jpg"
            if src.is_file():
                bad = malformed_dir / "malformed_truncated_mjpeg.jpg"
                raw = src.read_bytes()
                # Truncate inside scan header so strict FFmpeg explode fails cleanly.
                bad.write_bytes(raw[:24] + b"\xFF\xDA\x00\x02\xDE\xAD")
                cases.append(CorpusCase(
                    case_id="malformed:mjpeg:truncated_scan_header",
                    codec="mjpeg",
                    kind="malformed",
                    stream_path=bad,
                    oracle_path=None,
                    expected_meta={"expectOracleError": True, "derivedFrom": "gray_17x19_rst0.baseline.jpg"},
                ))

    return cases


def evaluate_case(
    case: CorpusCase,
    *,
    ffmpeg_bin: Path,
    ffprobe_bin: Path,
    allowed_roots: tuple[Path, ...],
    timeout_sec: float,
    max_stdout_bytes: int,
    repo_root: Path,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Execute ffprobe + ffmpeg on one synthetic fixture case with immutability & taint checks."""
    resolved, err_code, err_msg = validate_fixture_path(case.stream_path, allowed_roots)
    if resolved is None:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "classification": "divergence",
                "errorCode": err_code,
                "detail": err_msg,
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": 0,
            },
            None,
        )

    pre_sha = sha256_file(resolved)
    input_bytes = resolved.stat().st_size
    try:
        rel_stream = str(resolved.relative_to(repo_root.resolve()))
    except ValueError:
        rel_stream = resolved.name

    # Malformed hostile probe: verify ffmpeg -xerror -err_detect explode rejects cleanly.
    if case.kind == "malformed":
        if case.codec == "mjpeg":
            decoded, res = ffmpeg_decode_mjpeg_luma(
                ffmpeg_bin,
                resolved,
                timeout_sec=timeout_sec,
                max_stdout_bytes=max_stdout_bytes,
                strict_errors=True,
            )
            failed_cleanly = (decoded is None) and (not res.timed_out) and (res.exit_code not in (None, 0))
        else:
            frames, res = ffmpeg_decode_framehash(
                ffmpeg_bin,
                resolved,
                timeout_sec=timeout_sec,
                strict_errors=True,
            )
            failed_cleanly = (frames is None) and (not res.timed_out) and (res.exit_code not in (None, 0))

        post_sha = sha256_file(resolved)
        if post_sha != pre_sha:
            return (
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "stream": rel_stream,
                    "classification": "divergence",
                    "errorCode": "ERR-LAB-MEDIA-INPUT-MUTATED-001",
                    "detail": "fixture file mutated during oracle execution",
                    "orphanProcesses": res.orphan_processes,
                },
                None,
            )

        classification = "error_only_agreement" if failed_cleanly else "divergence"
        # Minimize failing malformed sample to prove reproducer minimization works deterministically.
        raw_bytes = resolved.read_bytes()
        with tempfile.TemporaryDirectory(prefix="fss_lab_min_") as tmp:
            tmp_file = Path(tmp) / resolved.name

            def _still_fails(cand: bytes) -> bool:
                tmp_file.write_bytes(cand)
                if case.codec == "mjpeg":
                    d, r = ffmpeg_decode_mjpeg_luma(
                        ffmpeg_bin, tmp_file, timeout_sec=min(timeout_sec, 5.0),
                        max_stdout_bytes=max_stdout_bytes, strict_errors=True,
                    )
                    return (d is None) and (not r.timed_out) and (r.exit_code not in (None, 0))
                f, r = ffmpeg_decode_framehash(
                    ffmpeg_bin, tmp_file, timeout_sec=min(timeout_sec, 5.0), strict_errors=True,
                )
                return (f is None) and (not r.timed_out) and (r.exit_code not in (None, 0))

            minimized, probes = minimize_failure_payload(raw_bytes, _still_fails, max_probes=5)

        repro = {
            "caseId": case.case_id,
            "codec": case.codec,
            "kind": "malformed_error_agreement" if failed_cleanly else "malformed_unexpected_accept",
            "originalBytes": len(raw_bytes),
            "minimizedBytes": len(minimized),
            "minimizationProbes": probes,
            "originalDigest": lab_digest(pre_sha),
            "minimizedDigest": lab_digest(sha256_bytes(minimized)),
            "minimizedHexPrefix": minimized[:32].hex(),
            "reproCommand": (
                f"ffmpeg -nostdin -hide_banner -loglevel error -threads 1 "
                f"-protocol_whitelist file,pipe -xerror -err_detect explode -i <fixture> -f null -"
            ),
        }
        rec = {
            "caseId": case.case_id,
            "codec": case.codec,
            "kind": case.kind,
            "stream": rel_stream,
            "inputBytes": input_bytes,
            "inputSha256": canonical_digest(pre_sha),
            "classification": classification,
            "errorCode": None if failed_cleanly else "ERR-LAB-MEDIA-DIVERGENCE-001",
            "oracleExitCode": res.exit_code,
            "timedOut": res.timed_out,
            "durationMs": res.duration_ms,
            "stderrExcerpt": redact_text(res.stderr.decode("utf-8", errors="replace")[:MAX_EXCERPT_CHARS]),
            "provenanceClass": PROVENANCE_CLASS,
            "taintMarker": TAINT_MARKER,
            "mayClaimProductionAuthority": False,
            "orphanProcesses": res.orphan_processes,
        }
        return rec, repro

    # Run ffprobe first on admitted and unsupported fixtures.
    probe_meta, probe_res = ffprobe_stream(ffprobe_bin, resolved, timeout_sec=timeout_sec)
    if probe_meta is None:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "inputBytes": input_bytes,
                "inputSha256": canonical_digest(pre_sha),
                "classification": "divergence",
                "errorCode": "ERR-LAB-MEDIA-TIMEOUT-001" if probe_res.timed_out else "ERR-LAB-MEDIA-FFPROBE-FAILED-001",
                "detail": redact_text(probe_res.stderr.decode("utf-8", errors="replace")[:MAX_EXCERPT_CHARS]),
                "timedOut": probe_res.timed_out,
                "durationMs": probe_res.duration_ms,
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": probe_res.orphan_processes,
            },
            None,
        )

    # Unsupported negative stream verification (ADR-0010 `intentional_unsupported`).
    if case.kind == "unsupported":
        post_sha = sha256_file(resolved)
        if post_sha != pre_sha:
            return (
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "stream": rel_stream,
                    "classification": "divergence",
                    "errorCode": "ERR-LAB-MEDIA-INPUT-MUTATED-001",
                    "detail": "fixture file mutated during ffprobe execution",
                    "orphanProcesses": probe_res.orphan_processes,
                },
                None,
            )
        profile = probe_meta.get("profile")
        pix_fmt = probe_meta.get("pixFmt")
        if case.codec == "h264":
            is_outside_admitted = (profile not in ADMITTED_H264_PROFILES) or (pix_fmt not in ADMITTED_H264_PIX_FMTS)
        elif case.codec == "h265":
            is_outside_admitted = (profile not in ADMITTED_H265_PROFILES) or (pix_fmt not in ADMITTED_H265_PIX_FMTS)
        else:
            is_outside_admitted = True

        classification = "intentional_unsupported" if is_outside_admitted else "divergence"
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "inputBytes": input_bytes,
                "inputSha256": canonical_digest(pre_sha),
                "ffprobe": probe_meta,
                "classification": classification,
                "errorCode": None if is_outside_admitted else "ERR-LAB-MEDIA-DIVERGENCE-001",
                "detail": (
                    f"confirmed outside admitted pure-Rust subset (profile={profile!r}, pix_fmt={pix_fmt!r})"
                    if is_outside_admitted
                    else f"unsupported negative fixture unexpectedly probed as admitted (profile={profile!r}, pix_fmt={pix_fmt!r})"
                ),
                "durationMs": probe_res.duration_ms,
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": probe_res.orphan_processes,
            },
            None,
        )

    # Admitted stream: verify oracle path exists inside allowed_roots.
    if case.oracle_path is None:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "inputBytes": input_bytes,
                "inputSha256": canonical_digest(pre_sha),
                "ffprobe": probe_meta,
                "classification": "divergence",
                "errorCode": "ERR-LAB-MEDIA-ORACLE-FIXTURE-MISSING-001",
                "detail": "committed oracle fixture file missing for admitted stream",
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": probe_res.orphan_processes,
            },
            None,
        )
    resolved_oracle, o_code, o_msg = validate_fixture_path(case.oracle_path, allowed_roots)
    if resolved_oracle is None:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "classification": "divergence",
                "errorCode": o_code,
                "detail": o_msg,
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": probe_res.orphan_processes,
            },
            None,
        )

    # Branch by codec family: MJPEG vs H.264/H.265.
    if case.codec == "mjpeg":
        exp_in_sha = case.expected_meta.get("expectedInputSha256")
        if exp_in_sha and pre_sha != exp_in_sha:
            return (
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "stream": rel_stream,
                    "classification": "divergence",
                    "errorCode": "ERR-LAB-MEDIA-DIVERGENCE-001",
                    "detail": f"input JPEG digest mismatch vs manifest: got {pre_sha}, expected {exp_in_sha}",
                    "orphanProcesses": probe_res.orphan_processes,
                },
                None,
            )
        luma_bytes, dec_res = ffmpeg_decode_mjpeg_luma(
            ffmpeg_bin,
            resolved,
            timeout_sec=timeout_sec,
            max_stdout_bytes=max_stdout_bytes,
        )
        post_sha = sha256_file(resolved)
        orphans = probe_res.orphan_processes + dec_res.orphan_processes
        if post_sha != pre_sha:
            return (
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "stream": rel_stream,
                    "classification": "divergence",
                    "errorCode": "ERR-LAB-MEDIA-INPUT-MUTATED-001",
                    "detail": "MJPEG fixture mutated during oracle execution",
                    "orphanProcesses": orphans,
                },
                None,
            )
        if luma_bytes is None:
            return (
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "stream": rel_stream,
                    "ffprobe": probe_meta,
                    "classification": "divergence",
                    "errorCode": "ERR-LAB-MEDIA-TIMEOUT-001" if dec_res.timed_out else "ERR-LAB-MEDIA-FFMPEG-FAILED-001",
                    "detail": redact_text(dec_res.stderr.decode("utf-8", errors="replace")[:MAX_EXCERPT_CHARS]),
                    "timedOut": dec_res.timed_out,
                    "orphanProcesses": orphans,
                },
                None,
            )

        expected_luma = resolved_oracle.read_bytes()
        expected_w = case.expected_meta.get("width")
        expected_h = case.expected_meta.get("height")
        obs_sha = sha256_bytes(luma_bytes)
        exp_sha = sha256_bytes(expected_luma)
        dim_ok = (
            probe_meta.get("codecName") in ADMITTED_MJPEG_CODECS
            and (expected_w is None or probe_meta.get("width") == expected_w)
            and (expected_h is None or probe_meta.get("height") == expected_h)
        )
        exact_match = dim_ok and (luma_bytes == expected_luma)
        repro_entry: dict[str, Any] | None = None
        first_diff: dict[str, Any] | None = None
        if not exact_match:
            max_abs = 0
            first_pos = None
            shared = min(len(luma_bytes), len(expected_luma))
            for i in range(shared):
                d = abs(luma_bytes[i] - expected_luma[i])
                if d > max_abs:
                    max_abs = d
                if d > 0 and first_pos is None:
                    first_pos = i
            w_val = expected_w or probe_meta.get("width") or 1
            first_diff = {
                "observedBytes": len(luma_bytes),
                "expectedBytes": len(expected_luma),
                "firstByteOffset": first_pos,
                "x": (first_pos % w_val) if first_pos is not None else None,
                "y": (first_pos // w_val) if first_pos is not None else None,
                "observedSample": luma_bytes[first_pos] if first_pos is not None else None,
                "expectedSample": expected_luma[first_pos] if first_pos is not None else None,
                "maxAbsDiff": max_abs,
                "dimensionsMatched": dim_ok,
            }
            repro_entry = {
                "caseId": case.case_id,
                "codec": "mjpeg",
                "kind": "pixel_divergence",
                "stream": rel_stream,
                "originalBytes": input_bytes,
                "minimizedBytes": input_bytes,
                "originalDigest": lab_digest(pre_sha),
                "observedOutputDigest": lab_digest(obs_sha),
                "expectedOutputDigest": lab_digest(exp_sha),
                "firstDiff": first_diff,
                "reproCommand": (
                    f"ffmpeg -nostdin -hide_banner -loglevel error -threads 1 "
                    f"-protocol_whitelist file,pipe -i {rel_stream} -c:v rawvideo -pix_fmt gray -f rawvideo -"
                ),
            }

        return (
            {
                "caseId": case.case_id,
                "codec": "mjpeg",
                "kind": case.kind,
                "stream": rel_stream,
                "inputBytes": input_bytes,
                "inputSha256": canonical_digest(pre_sha),
                "ffprobe": probe_meta,
                "frameCount": 1,
                "decodedBytes": len(luma_bytes),
                "comparatorDigest": lab_digest(obs_sha),
                "committedOracleDigest": lab_digest(exp_sha),
                "classification": "agreement" if exact_match else "divergence",
                "errorCode": None if exact_match else "ERR-LAB-MEDIA-DIVERGENCE-001",
                "firstDiff": first_diff,
                "durationMs": probe_res.duration_ms + dec_res.duration_ms,
                "provenanceClass": PROVENANCE_CLASS,
                "taintMarker": TAINT_MARKER,
                "mayClaimProductionAuthority": False,
                "orphanProcesses": orphans,
            },
            repro_entry,
        )

    # H.264 and H.265 framehash bit-exact differential comparison.
    expected_header, expected_frames = parse_committed_framehash(resolved_oracle)
    observed_frames, dec_res = ffmpeg_decode_framehash(
        ffmpeg_bin,
        resolved,
        timeout_sec=timeout_sec,
    )
    post_sha = sha256_file(resolved)
    orphans = probe_res.orphan_processes + dec_res.orphan_processes
    if post_sha != pre_sha:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "classification": "divergence",
                "errorCode": "ERR-LAB-MEDIA-INPUT-MUTATED-001",
                "detail": "bitstream fixture mutated during oracle execution",
                "orphanProcesses": orphans,
            },
            None,
        )
    if observed_frames is None:
        return (
            {
                "caseId": case.case_id,
                "codec": case.codec,
                "kind": case.kind,
                "stream": rel_stream,
                "ffprobe": probe_meta,
                "classification": "divergence",
                "errorCode": "ERR-LAB-MEDIA-TIMEOUT-001" if dec_res.timed_out else "ERR-LAB-MEDIA-FFMPEG-FAILED-001",
                "detail": redact_text(dec_res.stderr.decode("utf-8", errors="replace")[:MAX_EXCERPT_CHARS]),
                "timedOut": dec_res.timed_out,
                "orphanProcesses": orphans,
            },
            None,
        )

    if case.codec == "h264":
        probe_admitted = (
            probe_meta.get("codecName") == "h264"
            and probe_meta.get("profile") in ADMITTED_H264_PROFILES
            and probe_meta.get("pixFmt") in ADMITTED_H264_PIX_FMTS
        )
    else:
        probe_admitted = (
            probe_meta.get("codecName") == "hevc"
            and probe_meta.get("profile") in ADMITTED_H265_PROFILES
            and probe_meta.get("pixFmt") in ADMITTED_H265_PIX_FMTS
        )

    mismatch: dict[str, Any] | None = None
    if not probe_admitted:
        mismatch = {
            "reason": "ffprobe_outside_admitted_profile_or_pixfmt",
            "profile": probe_meta.get("profile"),
            "pixFmt": probe_meta.get("pixFmt"),
        }
    elif len(observed_frames) != len(expected_frames):
        mismatch = {
            "reason": "frame_count_mismatch",
            "observedFrames": len(observed_frames),
            "expectedFrames": len(expected_frames),
        }
    else:
        for obs, exp in zip(observed_frames, expected_frames):
            if obs["bytes"] != exp["bytes"] or obs["sha256"] != exp["sha256"]:
                mismatch = {
                    "reason": "frame_digest_or_size_mismatch",
                    "frameIndex": exp["index"],
                    "observedBytes": obs["bytes"],
                    "expectedBytes": exp["bytes"],
                    "observedDigest": lab_digest(obs["sha256"]),
                    "expectedDigest": lab_digest(exp["sha256"]),
                }
                break

    # Compute deterministic sequence digest over all frames (tainted lab:sha256).
    seq_obs = sha256_bytes(
        "\n".join(f"{f['index']} {f['bytes']} {f['sha256']}" for f in observed_frames).encode("utf-8")
    )
    seq_exp = sha256_bytes(
        "\n".join(f"{f['index']} {f['bytes']} {f['sha256']}" for f in expected_frames).encode("utf-8")
    )

    repro_entry = None
    if mismatch is not None:
        repro_entry = {
            "caseId": case.case_id,
            "codec": case.codec,
            "kind": "framehash_divergence",
            "stream": rel_stream,
            "originalBytes": input_bytes,
            "minimizedBytes": input_bytes,
            "originalDigest": lab_digest(pre_sha),
            "observedSequenceDigest": lab_digest(seq_obs),
            "expectedSequenceDigest": lab_digest(seq_exp),
            "firstDiff": mismatch,
            "reproCommand": (
                f"ffmpeg -nostdin -hide_banner -loglevel error -threads 1 "
                f"-protocol_whitelist file,pipe -i {rel_stream} -fps_mode passthrough "
                f"-c:v rawvideo -pix_fmt yuv420p -f framehash -hash sha256 -"
            ),
        }

    return (
        {
            "caseId": case.case_id,
            "codec": case.codec,
            "kind": case.kind,
            "stream": rel_stream,
            "inputBytes": input_bytes,
            "inputSha256": canonical_digest(pre_sha),
            "ffprobe": probe_meta,
            "committedOracleHeader": expected_header,
            "frameCount": len(observed_frames),
            "expectedFrameCount": len(expected_frames),
            "comparatorDigest": lab_digest(seq_obs),
            "committedOracleDigest": lab_digest(seq_exp),
            "classification": "agreement" if mismatch is None else "divergence",
            "errorCode": None if mismatch is None else "ERR-LAB-MEDIA-DIVERGENCE-001",
            "firstDiff": mismatch,
            "durationMs": probe_res.duration_ms + dec_res.duration_ms,
            "provenanceClass": PROVENANCE_CLASS,
            "taintMarker": TAINT_MARKER,
            "mayClaimProductionAuthority": False,
            "orphanProcesses": orphans,
        },
        repro_entry,
    )


def publish_bundle(
    bundle_dir: Path,
    *,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    reproducers: list[dict[str, Any]],
    oracle_env: dict[str, Any],
) -> dict[str, Any]:
    """Redact all 6 bundle files and publish atomically root-last (`manifest.json` last)."""
    clean_report = redact_obj(report)
    clean_events = [redact_obj(ev) for ev in events]
    clean_repros = redact_obj({
        "schema": REPRODUCER_SCHEMA,
        "provenanceClass": PROVENANCE_CLASS,
        "taintMarker": TAINT_MARKER,
        "mayClaimProductionAuthority": False,
        "reproducers": reproducers,
    })
    clean_env = redact_obj(oracle_env)

    counts = clean_report.get("conformanceCounts", {})
    summary_lines = [
        "# FSS-118 Sealed FFmpeg/ffprobe Laboratory Media Differential Report",
        "",
        f"- **Schema:** `{SCHEMA}`",
        f"- **Verdict:** `{clean_report.get('verdict')}`",
        f"- **Terminal State:** `{clean_report.get('terminalState')}`",
        f"- **Provenance Class:** `{PROVENANCE_CLASS}` (`{TAINT_MARKER}`)",
        f"- **May Claim Production Authority:** `false`",
        f"- **Scope / Codecs:** `{clean_report.get('scope')}` / `{','.join(clean_report.get('codecs', []))}`",
        f"- **Generation Lease:** `{clean_report.get('leasedGeneration')}`",
        f"- **Cases Executed / Discovered:** `{clean_report.get('casesExecuted')}` / `{clean_report.get('casesDiscovered')}`",
        f"- **Orphan Processes:** `{clean_report.get('orphanProcesses')}`",
        "",
        "## ADR-0010 5-Way Conformance Accounting",
        "",
        "| Classification | Count |",
        "| --- | ---: |",
    ]
    for cls in CONFORMANCE_CLASSES:
        summary_lines.append(f"| `{cls}` | {counts.get(cls, 0)} |")
    summary_lines.extend([
        "",
        "## Production-Absence Proof",
        "",
        f"- **All Absence Checks Passed:** `{clean_report.get('productionAbsence', {}).get('ok')}`",
    ])
    if clean_report.get("errorCode"):
        summary_lines.extend([
            "",
            "## Failure / Recovery Guidance",
            "",
            f"- **Error Code:** `{clean_report.get('errorCode')}`",
            f"- **Recovery Guidance:** `{clean_report.get('recoveryGuidance')}`",
        ])
    summary_md = redact_text("\n".join(summary_lines) + "\n")

    payloads: dict[str, bytes] = {
        "report.json": (json.dumps(clean_report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "summary.md": summary_md.encode("utf-8"),
        "events.jsonl": (
            "".join(json.dumps(ev, sort_keys=True) + "\n" for ev in clean_events)
        ).encode("utf-8"),
        "reproducers.json": (json.dumps(clean_repros, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "oracle_environment.json": (json.dumps(clean_env, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    }

    # Publish all 5 leaf artifacts FIRST via atomic_write_bytes.
    file_entries: list[dict[str, Any]] = []
    for rel_name in ("report.json", "summary.md", "events.jsonl", "reproducers.json", "oracle_environment.json"):
        data = payloads[rel_name]
        qualification_receipt.atomic_write_bytes(bundle_dir / rel_name, data)
        file_entries.append({
            "path": rel_name,
            "bytes": len(data),
            "sha256": canonical_digest(sha256_bytes(data)),
        })

    # Root-last publication: write manifest.json strictly LAST.
    manifest = redact_obj({
        "schema": BUNDLE_SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "runnerGeneration": RUNNER_GENERATION,
        "provenanceClass": PROVENANCE_CLASS,
        "taintMarker": TAINT_MARKER,
        "mayClaimProductionAuthority": False,
        "mayClaimSourceEvidence": False,
        "verdict": clean_report.get("verdict"),
        "terminalState": clean_report.get("terminalState"),
        "reportDigest": canonical_digest(sha256_bytes(payloads["report.json"])),
        "files": file_entries,
    })
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    qualification_receipt.atomic_write_bytes(bundle_dir / "manifest.json", manifest_bytes)
    return manifest


def verify_bundle(bundle_dir: Path) -> tuple[bool, dict[str, Any]]:
    """Standalone offline verifier for a published FSS-118 differential proof bundle."""
    errors: list[str] = []
    bdir = bundle_dir.resolve()
    manifest_path = bdir / "manifest.json"
    if not manifest_path.is_file():
        return False, {
            "schema": "fss.lab_media_differential_bundle_verification.v1",
            "bundleDir": str(bdir),
            "verdict": "fail",
            "errors": ["manifest.json missing"],
        }
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return False, {
            "schema": "fss.lab_media_differential_bundle_verification.v1",
            "bundleDir": str(bdir),
            "verdict": "fail",
            "errors": [f"manifest.json malformed JSON: {exc}"],
        }

    if manifest.get("schema") != BUNDLE_SCHEMA:
        errors.append(f"unexpected bundle schema: {manifest.get('schema')!r}")
    if manifest.get("provenanceClass") != PROVENANCE_CLASS:
        errors.append(f"invalid provenanceClass: {manifest.get('provenanceClass')!r}")
    if manifest.get("taintMarker") != TAINT_MARKER:
        errors.append(f"invalid taintMarker: {manifest.get('taintMarker')!r}")
    if manifest.get("mayClaimProductionAuthority") is not False:
        errors.append("bundle must declare mayClaimProductionAuthority=false")
    if manifest.get("mayClaimSourceEvidence") is not False:
        errors.append("bundle must declare mayClaimSourceEvidence=false")

    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("manifest.files missing or empty")
        files = []

    seen_paths: set[str] = set()
    verified_digests: dict[str, str] = {}
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("non-object entry in manifest.files")
            continue
        rel = entry.get("path")
        safe = qualification_receipt.safe_bundle_path(bdir, rel)
        if safe is None:
            errors.append(f"unsafe or escaping bundle path refused: {rel!r}")
            continue
        # Also refuse symlinks directly inside bundle dir even if pointing inside.
        raw_target = bdir / str(rel)
        if raw_target.is_symlink():
            errors.append(f"symlink entry refused inside proof bundle: {rel!r}")
            continue
        if not safe.is_file():
            errors.append(f"missing bundle member: {rel!r}")
            continue
        seen_paths.add(str(rel))
        actual_bytes = safe.read_bytes()
        actual_sha = canonical_digest(sha256_bytes(actual_bytes))
        if actual_sha != entry.get("sha256"):
            errors.append(f"digest mismatch for {rel}: actual={actual_sha} expected={entry.get('sha256')}")
        if len(actual_bytes) != entry.get("bytes"):
            errors.append(f"byte length mismatch for {rel}: actual={len(actual_bytes)} expected={entry.get('bytes')}")
        verified_digests[str(rel)] = actual_sha

    required_members = {"report.json", "summary.md", "events.jsonl", "reproducers.json", "oracle_environment.json"}
    missing = sorted(required_members - seen_paths)
    if missing:
        errors.append(f"missing required bundle members in manifest: {missing}")

    if "report.json" in verified_digests:
        if verified_digests["report.json"] != manifest.get("reportDigest"):
            errors.append("manifest.reportDigest does not match report.json digest")
        try:
            rep = json.loads((bdir / "report.json").read_text(encoding="utf-8"))
            if rep.get("schema") != SCHEMA:
                errors.append(f"unexpected report schema: {rep.get('schema')!r}")
            if rep.get("verdict") != manifest.get("verdict"):
                errors.append(f"manifest verdict {manifest.get('verdict')!r} != report verdict {rep.get('verdict')!r}")
            if rep.get("mayClaimProductionAuthority") is not False:
                errors.append("report must declare mayClaimProductionAuthority=false")
            if rep.get("taintMarker") != TAINT_MARKER:
                errors.append("report missing laboratory taint marker")
        except ValueError as exc:
            errors.append(f"report.json malformed JSON: {exc}")

    ok = len(errors) == 0
    return ok, {
        "schema": "fss.lab_media_differential_bundle_verification.v1",
        "bundleDir": str(bdir),
        "verdict": "pass" if ok else "fail",
        "bundleVerdict": manifest.get("verdict"),
        "verifiedFiles": len(verified_digests),
        "errors": errors,
    }


def format_surface_output(report: dict[str, Any], surface: str) -> str:
    """Render identical canonical payload across json, cli, mcp, and human surfaces."""
    clean = redact_obj(report)
    if surface == "json":
        return json.dumps(clean, indent=2, sort_keys=True)
    if surface == "mcp":
        envelope = {
            "schema": "fss.mcp.agent_response_envelope.v1",
            "tool": "lab_media_differential_runner",
            "verdict": clean["verdict"],
            "terminalState": clean["terminalState"],
            "provenanceClass": clean["provenanceClass"],
            "taintMarker": clean["taintMarker"],
            "mayClaimProductionAuthority": clean["mayClaimProductionAuthority"],
            "errorCode": clean.get("errorCode"),
            "payload": clean,
        }
        return json.dumps(envelope, indent=2, sort_keys=True)
    if surface == "cli":
        counts = clean.get("conformanceCounts", {})
        return (
            f"FSS-118 lab_media_differential_runner verdict={clean['verdict']} "
            f"state={clean['terminalState']} taint={clean['taintMarker']} "
            f"executed={clean['casesExecuted']}/{clean['casesDiscovered']} "
            f"agreement={counts.get('agreement', 0)} divergence={counts.get('divergence', 0)} "
            f"error_only={counts.get('error_only_agreement', 0)} "
            f"unsupported={counts.get('intentional_unsupported', 0)} "
            f"unexercised={counts.get('unexercised', 0)} "
            f"orphans={clean['orphanProcesses']} "
            f"error={clean.get('errorCode') or 'none'}"
        )
    # human surface
    counts = clean.get("conformanceCounts", {})
    lines = [
        f"FSS-118 Sealed FFmpeg/ffprobe Lab Differential Runner [{clean['verdict'].upper()}]",
        f"  Terminal state : {clean['terminalState']}",
        f"  Provenance     : {clean['provenanceClass']} ({clean['taintMarker']})",
        f"  Prod authority : {clean['mayClaimProductionAuthority']} (strictly lab-only)",
        f"  Scope / codecs : {clean['scope']} / {', '.join(clean['codecs'])}",
        f"  Generation     : {clean['leasedGeneration']}",
        f"  Cases          : {clean['casesExecuted']} executed / {clean['casesDiscovered']} discovered",
        f"  Accounting     : agreement={counts.get('agreement', 0)}, divergence={counts.get('divergence', 0)}, "
        f"error_only_agreement={counts.get('error_only_agreement', 0)}, "
        f"intentional_unsupported={counts.get('intentional_unsupported', 0)}, "
        f"unexercised={counts.get('unexercised', 0)}",
        f"  Orphans        : {clean['orphanProcesses']}",
    ]
    if clean.get("errorCode"):
        lines.append(f"  Error          : {clean['errorCode']} ({clean.get('recoveryGuidance')})")
    return "\n".join(lines)


def _base_report(
    *,
    scope: str,
    codecs: list[str],
    generation: int,
    verdict: str,
    terminal_state: str,
    error_code: str | None,
    recovery_guidance: str,
    oracle_env: dict[str, Any],
    production_absence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "contractBasis": CONTRACT_BASIS,
        "runnerGeneration": RUNNER_GENERATION,
        "provenanceClass": PROVENANCE_CLASS,
        "taintMarker": TAINT_MARKER,
        "mayClaimProductionAuthority": False,
        "mayClaimSourceEvidence": False,
        "mayEnterEffectPath": False,
        "scope": scope,
        "codecs": codecs,
        "leasedGeneration": generation,
        "verdict": verdict,
        "terminalState": terminal_state,
        "errorCode": error_code,
        "recoveryGuidance": recovery_guidance,
        "oracleEnvironment": oracle_env,
        "productionAbsence": production_absence or {"ok": False, "checks": {}},
        "casesDiscovered": 0,
        "casesExecuted": 0,
        "totalInputBytes": 0,
        "orphanProcesses": 0,
        "conformanceCounts": {k: 0 for k in CONFORMANCE_CLASSES},
        "cases": [],
    }


def cmd_run(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    codecs = sorted(set(c.strip().lower() for c in args.codecs.split(",") if c.strip()))
    valid_codecs = {"h264", "h265", "mjpeg"}
    if not codecs or any(c not in valid_codecs for c in codecs):
        print(f"invalid --codecs value: {args.codecs!r} (expected subset of h264,h265,mjpeg)", file=sys.stderr)
        return 1

    events: list[dict[str, Any]] = []
    reproducers: list[dict[str, Any]] = []

    def emit_event(phase: str, status: str, detail: dict[str, Any]) -> None:
        events.append({
            "schema": EVENT_SCHEMA,
            "seq": len(events),
            "phase": phase,
            "status": status,
            "detail": detail,
        })

    oracle_env: dict[str, Any] = {
        "schema": ENV_SCHEMA,
        "host": platform.machine() + "-" + platform.system().lower(),
        "python": platform.python_version(),
        "protocolWhitelist": "file,pipe",
        "threads": 1,
        "sealedEnvKeys": ["PATH", "LC_ALL", "LANG", "TZ"],
        "ffmpeg": {"available": False, "path": None, "version": None},
        "ffprobe": {"available": False, "path": None, "version": None},
    }

    # 1. Explicit lab-authority gate BEFORE any subprocess invocation.
    authority = (args.lab_authority or "").strip()
    if not authority:
        emit_event("authority_gate", "refused", {"errorCode": "ERR-LAB-MEDIA-UNAUTHORIZED-001"})
        report = _base_report(
            scope=args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="fail",
            terminal_state="unauthorized",
            error_code="ERR-LAB-MEDIA-UNAUTHORIZED-001",
            recovery_guidance="Provide an explicit non-empty --lab-authority token scoped to offline laboratory qualification.",
            oracle_env=oracle_env,
        )
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return 1
    emit_event("authority_gate", "admitted", {"authorityPresent": True, "authorityDigest": canonical_digest(sha256_bytes(authority.encode("utf-8")))})

    # 2. Pre-run generation-lease fence.
    if args.generation <= 0 or (args.expected_generation is not None and args.generation != args.expected_generation):
        emit_event("generation_fence", "stale", {"leased": args.generation, "expected": args.expected_generation})
        report = _base_report(
            scope=args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="fail",
            terminal_state="stale_generation",
            error_code="ERR-LAB-MEDIA-STALE-GENERATION-001",
            recovery_guidance="Re-acquire a fresh immutable generation lease before re-running laboratory comparison.",
            oracle_env=oracle_env,
        )
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return 1

    # 3. Validate explicit custom fixture input (if provided) before probing oracles.
    allowed_roots: list[Path] = [
        repo_root / "crates" / "fss-codec-h264" / "tests" / "fixtures",
        repo_root / "crates" / "fss-codec-h265" / "tests" / "fixtures",
        repo_root / "crates" / "fss-codec-mjpeg" / "tests" / "fixtures",
    ]
    if args.extra_fixture_root:
        for extra in args.extra_fixture_root:
            extra_p = Path(extra)
            for seg in extra_p.parts:
                if seg.lower() in PRIVATE_PATH_SEGMENTS:
                    emit_event("fixture_root_gate", "refused", {"errorCode": "ERR-LAB-MEDIA-PRIVATE-MEDIA-REFUSED-001"})
                    report = _base_report(
                        scope=args.scope,
                        codecs=codecs,
                        generation=args.generation,
                        verdict="fail",
                        terminal_state="refused",
                        error_code="ERR-LAB-MEDIA-PRIVATE-MEDIA-REFUSED-001",
                        recovery_guidance="Remove private/secret path roots; only synthetic fixture roots are permitted.",
                        oracle_env=oracle_env,
                    )
                    if args.bundle_dir:
                        publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
                    print(format_surface_output(report, args.surface))
                    return 1
            allowed_roots.append(extra_p.resolve())

    # 4. Resolve FFmpeg and ffprobe binaries; fail honestly with exit 2 if unavailable.
    ffmpeg_bin, ffmpeg_err = resolve_oracle_binary(args.ffmpeg_bin, "ffmpeg")
    ffprobe_bin, ffprobe_err = resolve_oracle_binary(args.ffprobe_bin, "ffprobe")
    if ffmpeg_bin is None or ffprobe_bin is None:
        emit_event("oracle_probe", "unavailable", {"ffmpegError": ffmpeg_err, "ffprobeError": ffprobe_err})
        report = _base_report(
            scope=args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="unexercised",
            terminal_state="oracle_unavailable",
            error_code="ERR-LAB-MEDIA-ORACLE-UNAVAILABLE-001",
            recovery_guidance="Install pinned offline ffmpeg and ffprobe binaries in the lab environment; production operation is unaffected.",
            oracle_env=oracle_env,
        )
        report["conformanceCounts"]["unexercised"] = 1
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return 2

    probe_timeout = max(args.timeout_sec, 10.0)
    ffmpeg_ver, fver_err = probe_oracle_version(ffmpeg_bin, timeout_sec=probe_timeout)
    ffprobe_ver, pver_err = probe_oracle_version(ffprobe_bin, timeout_sec=probe_timeout)
    oracle_env["ffmpeg"] = {"available": ffmpeg_ver is not None, "path": str(ffmpeg_bin), "version": ffmpeg_ver}
    oracle_env["ffprobe"] = {"available": ffprobe_ver is not None, "path": str(ffprobe_bin), "version": ffprobe_ver}
    if ffmpeg_ver is None or ffprobe_ver is None:
        emit_event("oracle_probe", "unavailable", {"ffmpegError": fver_err, "ffprobeError": pver_err})
        report = _base_report(
            scope=args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="unexercised",
            terminal_state="oracle_unavailable",
            error_code="ERR-LAB-MEDIA-ORACLE-UNAVAILABLE-001",
            recovery_guidance="Repair or pin working offline ffmpeg/ffprobe binaries in the laboratory host.",
            oracle_env=oracle_env,
        )
        report["conformanceCounts"]["unexercised"] = 1
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return 2
    emit_event("oracle_probe", "available", {"ffmpegVersion": ffmpeg_ver, "ffprobeVersion": ffprobe_ver})

    # 5. Cross-check production-absence harnesses (ADR-0010 / FSS-024 / FSS-149).
    prod_absence = run_production_absence_checks(repo_root)
    emit_event("production_absence", "pass" if prod_absence["ok"] else "fail", {"ok": prod_absence["ok"]})
    if not prod_absence["ok"]:
        report = _base_report(
            scope=args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="fail",
            terminal_state="production_leak_detected",
            error_code="ERR-LAB-MEDIA-PRODUCTION-LEAK-001",
            recovery_guidance="Remove foreign runtime or lab-oracle leakage from the pure-Rust production closure immediately.",
            oracle_env=oracle_env,
            production_absence=prod_absence,
        )
        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return 1

    # 6. Build deterministic corpus (or single custom case).
    with tempfile.TemporaryDirectory(prefix="fss_lab_malformed_") as mal_tmp:
        mal_dir = Path(mal_tmp).resolve()
        allowed_roots.append(mal_dir)
        allowed_tuple = tuple(allowed_roots)

        if args.custom_stream is not None:
            resolved_c, c_err_code, c_err_msg = validate_fixture_path(args.custom_stream, allowed_tuple)
            if resolved_c is None:
                emit_event("custom_case_gate", "refused", {"errorCode": c_err_code, "detail": c_err_msg})
                report = _base_report(
                    scope="custom",
                    codecs=codecs,
                    generation=args.generation,
                    verdict="fail",
                    terminal_state="refused",
                    error_code=c_err_code,
                    recovery_guidance="Use a local synthetic fixture inside an allowed fixture root (no network URLs, symlinks escaping root, or private media paths).",
                    oracle_env=oracle_env,
                    production_absence=prod_absence,
                )
                if args.bundle_dir:
                    publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
                print(format_surface_output(report, args.surface))
                return 1
            cases = [
                CorpusCase(
                    case_id=f"custom:{codecs[0]}:{resolved_c.stem}",
                    codec=codecs[0],
                    kind=args.custom_kind,
                    stream_path=resolved_c,
                    oracle_path=Path(args.custom_oracle) if args.custom_oracle else None,
                    expected_meta={},
                )
            ]
        else:
            cases = discover_corpus(
                repo_root,
                scope=args.scope,
                codecs=frozenset(codecs),
                malformed_dir=None if args.no_malformed_probes else mal_dir,
            )

        report = _base_report(
            scope="custom" if args.custom_stream else args.scope,
            codecs=codecs,
            generation=args.generation,
            verdict="pass",
            terminal_state="completed",
            error_code=None,
            recovery_guidance="none",
            oracle_env=oracle_env,
            production_absence=prod_absence,
        )
        report["casesDiscovered"] = len(cases)
        if not cases:
            report["verdict"] = "unexercised"
            report["terminalState"] = "empty_corpus"
            report["errorCode"] = "ERR-LAB-MEDIA-EMPTY-CORPUS-001"
            report["recoveryGuidance"] = "Verify fixture directories exist and match selected --codecs / --scope."
            report["conformanceCounts"]["unexercised"] = 1
            if args.bundle_dir:
                publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
            print(format_surface_output(report, args.surface))
            return 1

        total_input_bytes = 0
        total_orphans = 0
        divergence_error: str | None = None
        stopped_terminal: str | None = None
        stopped_error: str | None = None

        for idx, case in enumerate(cases):
            # Cooperative cancellation checkpoint between bounded cases.
            if args.cancel_after_cases is not None and idx >= args.cancel_after_cases:
                stopped_terminal = "cancelled"
                stopped_error = "ERR-LAB-MEDIA-CANCELLED-001"
                emit_event("cancellation", "cancelled", {"completedCases": idx, "remainingCases": len(cases) - idx})
                break

            # Hard case-count and total-input-byte budgets.
            if args.max_cases is not None and idx >= args.max_cases:
                stopped_terminal = "budget_exhausted"
                stopped_error = "ERR-LAB-MEDIA-BUDGET-EXHAUSTED-001"
                emit_event("budget", "exhausted", {"reason": "max_cases", "limit": args.max_cases, "completedCases": idx})
                break

            case_size = case.stream_path.stat().st_size if case.stream_path.is_file() else 0
            if total_input_bytes + case_size > args.max_total_input_bytes:
                stopped_terminal = "budget_exhausted"
                stopped_error = "ERR-LAB-MEDIA-BUDGET-EXHAUSTED-001"
                emit_event(
                    "budget",
                    "exhausted",
                    {
                        "reason": "max_total_input_bytes",
                        "limit": args.max_total_input_bytes,
                        "consumed": total_input_bytes,
                        "nextCaseBytes": case_size,
                    },
                )
                break

            rec, repro = evaluate_case(
                case,
                ffmpeg_bin=ffmpeg_bin,
                ffprobe_bin=ffprobe_bin,
                allowed_roots=allowed_tuple,
                timeout_sec=args.timeout_sec,
                max_stdout_bytes=args.max_stdout_bytes,
                repo_root=repo_root,
            )
            total_input_bytes += rec.get("inputBytes", 0)
            total_orphans += int(rec.get("orphanProcesses", 0))
            cls = rec["classification"]
            report["conformanceCounts"][cls] = report["conformanceCounts"].get(cls, 0) + 1
            report["cases"].append(rec)
            if repro is not None:
                reproducers.append(repro)
            if cls == "divergence" and divergence_error is None:
                divergence_error = rec.get("errorCode") or "ERR-LAB-MEDIA-DIVERGENCE-001"
            emit_event(
                "case_complete",
                cls,
                {
                    "caseId": case.case_id,
                    "codec": case.codec,
                    "kind": case.kind,
                    "errorCode": rec.get("errorCode"),
                    "durationMs": rec.get("durationMs", 0),
                },
            )

        # Post-run generation-lease fence (prevent stale publication).
        if args.post_generation is not None and args.post_generation != args.generation:
            emit_event("generation_fence", "stale_post", {"leased": args.generation, "observedPost": args.post_generation})
            report["casesExecuted"] = len(report["cases"])
            report["totalInputBytes"] = total_input_bytes
            report["orphanProcesses"] = total_orphans
            report["verdict"] = "fail"
            report["terminalState"] = "stale_generation"
            report["errorCode"] = "ERR-LAB-MEDIA-STALE-GENERATION-001"
            report["recoveryGuidance"] = "Generation advanced during execution; discard stale comparison and re-run on the new lease."
            if args.bundle_dir:
                publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
            print(format_surface_output(report, args.surface))
            return 1

        report["casesExecuted"] = len(report["cases"])
        report["totalInputBytes"] = total_input_bytes
        report["orphanProcesses"] = total_orphans
        remaining = report["casesDiscovered"] - report["casesExecuted"]
        if remaining > 0:
            report["conformanceCounts"]["unexercised"] += remaining

        if total_orphans > 0:
            report["verdict"] = "fail"
            report["terminalState"] = "orphan_process_detected"
            report["errorCode"] = "ERR-LAB-MEDIA-ORPHAN-PROCESS-001"
            report["recoveryGuidance"] = "Investigate un-reaped child process in sealed laboratory harness."
            exit_code = 1
        elif stopped_terminal == "cancelled":
            report["verdict"] = "cancelled"
            report["terminalState"] = "cancelled"
            report["errorCode"] = stopped_error
            report["recoveryGuidance"] = "Valid partial results preserved; re-run with full scope when ready."
            exit_code = 1
        elif stopped_terminal == "budget_exhausted":
            report["verdict"] = "budget_exhausted"
            report["terminalState"] = "budget_exhausted"
            report["errorCode"] = stopped_error
            report["recoveryGuidance"] = "Increase --max-cases / --max-total-input-bytes or narrow --scope / --codecs."
            exit_code = 1
        elif report["conformanceCounts"]["divergence"] > 0:
            report["verdict"] = "fail"
            report["terminalState"] = "divergence_detected"
            report["errorCode"] = divergence_error or "ERR-LAB-MEDIA-DIVERGENCE-001"
            report["recoveryGuidance"] = "Inspect reproducers.json and firstDiff; never weaken oracle parity or silence divergences."
            exit_code = 1
        else:
            report["verdict"] = "pass"
            report["terminalState"] = "completed"
            report["errorCode"] = None
            report["recoveryGuidance"] = "none"
            exit_code = 0

        if args.bundle_dir:
            publish_bundle(Path(args.bundle_dir), report=report, events=events, reproducers=reproducers, oracle_env=oracle_env)
        print(format_surface_output(report, args.surface))
        return exit_code


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    ok, result = verify_bundle(Path(args.bundle_dir))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="FSS-118 sealed offline FFmpeg/ffprobe laboratory media differential runner",
    )
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="Run sealed offline FFmpeg/ffprobe differential verification")
    r.add_argument("--lab-authority", default="", help="Required non-empty laboratory qualification authority token")
    r.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root path")
    r.add_argument("--scope", choices=("smoke", "full"), default="smoke", help="Fixture corpus scope")
    r.add_argument("--codecs", default="h264,h265,mjpeg", help="Comma-separated codec set (h264,h265,mjpeg)")
    r.add_argument("--generation", type=int, default=1, help="Immutable generation lease integer (>0)")
    r.add_argument("--expected-generation", type=int, default=None, help="Pre-run generation fence check")
    r.add_argument("--post-generation", type=int, default=None, help="Post-run generation fence check")
    r.add_argument("--ffmpeg-bin", default=None, help="Override path to ffmpeg executable")
    r.add_argument("--ffprobe-bin", default=None, help="Override path to ffprobe executable")
    r.add_argument("--timeout-sec", type=float, default=DEFAULT_TIMEOUT_SEC, help="Per-subprocess wall timeout seconds")
    r.add_argument("--max-stdout-bytes", type=int, default=DEFAULT_MAX_STDOUT_BYTES, help="Per-subprocess stdout byte ceiling")
    r.add_argument("--max-cases", type=int, default=None, help="Hard case budget ceiling")
    r.add_argument("--max-total-input-bytes", type=int, default=DEFAULT_MAX_TOTAL_INPUT_BYTES, help="Hard total input byte ceiling")
    r.add_argument("--cancel-after-cases", type=int, default=None, help="Cooperative cancellation checkpoint after N cases")
    r.add_argument("--no-malformed-probes", action="store_true", help="Skip synthetic malformed error-agreement probes")
    r.add_argument("--custom-stream", default=None, help="Evaluate one explicit synthetic fixture stream")
    r.add_argument("--custom-oracle", default=None, help="Committed oracle file for --custom-stream")
    r.add_argument("--custom-kind", choices=("admitted", "unsupported", "malformed"), default="admitted")
    r.add_argument("--extra-fixture-root", action="append", default=[], help="Additional synthetic fixture root directory")
    r.add_argument("--bundle-dir", default=None, help="Publish 6-file root-last proof bundle into this directory")
    r.add_argument("--surface", choices=("json", "cli", "mcp", "human"), default="json", help="Output projection surface")
    r.set_defaults(func=cmd_run)

    v = sub.add_parser("verify-bundle", help="Verify a published FSS-118 proof bundle offline")
    v.add_argument("bundle_dir", help="Bundle directory containing manifest.json")
    v.set_defaults(func=cmd_verify_bundle)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
