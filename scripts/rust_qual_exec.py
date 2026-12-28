#!/usr/bin/env python3
"""Own locked, offline Cargo checks through cancellation and receipt verification (RC-140)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import selectors
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

if __package__:
    from . import check_cargo_tests, qualification_receipt, secret_leak_scan
else:
    import check_cargo_tests
    import qualification_receipt
    import secret_leak_scan


MAX_STREAM = 16 * 1024 * 1024
LOG_NAME = "cargo_verification.json"
SHA = re.compile(r"sha256:[0-9a-f]{64}")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    return True


def _finish(proc: subprocess.Popen, record: dict, stopped: list) -> None:
    """Bound cleanup even after a capture failure or a successful launcher exit."""
    start = time.monotonic()
    try:
        for sig, grace in ((signal.SIGTERM, .2), (signal.SIGKILL, 3.0)):
            proc.poll()
            if not _alive(proc.pid):
                break
            try:
                os.killpg(proc.pid, sig)
                record.setdefault("drainAfter", record.get("reason"))
                record["signals"].append(sig.name)
            except ProcessLookupError:
                break
            until = time.monotonic() + grace
            while time.monotonic() < until:
                proc.poll()
                if not _alive(proc.pid):
                    break
                # A dead compiler can remain in the group until its new
                # parent collects it. After KILL only observe and reap.
                # An outer cancellation still has to fit the enclosing
                # supervisor's one-second grace, even if it arrives here.
                if stopped and time.monotonic() - start >= .6:
                    break
                time.sleep(.005)
        record["childExit"] = proc.poll()
        record["groupEmpty"] = not _alive(proc.pid)
        if proc.returncode is None or not record["groupEmpty"]:
            record["reason"] = "surviving_work"
    except OSError:
        record.setdefault("drainAfter", record.get("reason"))
        record["reason"] = "termination_failed"
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream:
                stream.close()
        record["drainMs"] = int(1000 * (time.monotonic() - start))


def _capture(proc: subprocess.Popen, deadline: float, stopped: list, streams: dict) -> str:
    # Never wait for an inherited pipe to close after the leader has exited.
    with selectors.DefaultSelector() as reader:
        for name in streams:
            stream = getattr(proc, name)
            os.set_blocking(stream.fileno(), False)
            reader.register(stream, selectors.EVENT_READ, name)
        while True:
            if stopped:
                return "cancelled"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout"
            if proc.poll() is not None:
                if _alive(proc.pid):
                    return "surviving_descendant"
                if not reader.get_map():
                    return "exited"
            if not reader.get_map():
                time.sleep(min(remaining, .01))
                continue
            ready = reader.select(min(remaining, .025))
            if not ready and proc.returncode is not None:
                return "capture_incomplete"
            for key, _ in ready:
                buf = streams[key.data]
                try:
                    chunk = os.read(key.fd, min(65536, MAX_STREAM + 1 - len(buf)))
                except BlockingIOError:
                    continue
                if not chunk:
                    reader.unregister(key.fileobj)
                else:
                    buf.extend(chunk)
                    if len(buf) > MAX_STREAM:
                        return "output_limit"


def _supervise(argv: list[str], root: Path, deadline: float, record: dict) -> dict:
    """A private group in the caller's session. Forward outer cancellation before returning."""
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    record.update(groupEmpty=False, signals=[], childExit=None, drainMs=0)
    env = dict(os.environ, RCH_ENABLED="false", CARGO_NET_OFFLINE="true", CARGO_TERM_COLOR="never")
    if "targetDir" in record:
        env.update(CARGO_TARGET_DIR=record["targetDir"], CARGO_BUILD_BUILD_DIR=record["buildDir"])
    originals = {}
    stopped = []

    def cancel(signum, _frame):
        if not stopped:
            stopped.append(signum)

    try:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            originals[sig] = signal.signal(sig, cancel)
        if stopped or time.monotonic() >= deadline:
            record["reason"] = "cancelled" if stopped else "timeout"
            return streams
        try:
            proc = subprocess.Popen(
                argv, cwd=root, env=env, shell=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, process_group=0,
            )
        except (OSError, ValueError):
            record["reason"] = "launch_failed"
            return streams
        try:
            record.update(groupId=proc.pid, callerGroup=os.getpgrp())
            record["reason"] = _capture(proc, deadline, stopped, streams)
        except (OSError, ValueError):
            record["reason"] = "capture_failed"
        finally:
            _finish(proc, record, stopped)
    finally:
        for sig, original in originals.items():
            signal.signal(sig, original)
        if stopped:
            record["cancelSignal"] = stopped[0]
            if record.get("reason") not in ("termination_failed", "surviving_work"):
                record["reason"] = "cancelled"
        for name, buf in streams.items():
            record[name + "Bytes"] = len(buf)
            record[name + "Digest"] = sha256_bytes(buf)
    return streams

def _inputs(root: Path, cargo: str) -> dict:
    def digest(path: Path) -> str:
        with path.open("rb") as stream:
            return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()

    source = {"executableDigest": digest(Path(cargo)), "cargoLockSha256": digest(root / "Cargo.lock")}
    for key, name in (("rustToolchainSha256", "rust-toolchain.toml"), ("manifestDeltaSha256", "MANIFEST.delta.sha256")):
        if (root / name).is_file():
            source[key] = digest(root / name)
    return source


def _compiled(args: list[str], streams: dict, record: dict) -> bool:
    try:
        err = streams["stderr"].decode()
        if args[0] == "check":
            return bool(re.search(r"^\s*Finished .+ profile .+ target\(s\) in ", err, re.MULTILINE))
        names, filtered = check_cargo_tests.parse(err + "\n" + streams["stdout"].decode(), ["lib"])["lib"]
        if "--" in args:
            pattern = args[args.index("--") + 1]
            if any(pattern not in name for name in names):
                return False
        elif filtered:
            return False
        record.update(verified=True, testsFailed=0, testsIgnored=0, testsPassed=len(names), testsFiltered=filtered,
                      testNamesDigest=sha256_bytes(json.dumps(sorted(names)).encode()))
        return True
    except (ValueError, IndexError):
        return False


def run_cargo_verification(
    repo_root: Path,
    cargo_args: list[str],
    *,
    timeout: float = 300,
    target_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify one lane's locked check or libtest suite. Never persist raw child output."""
    start = time.monotonic()
    root = repo_root.resolve()
    cargo = shutil.which("cargo")
    args = list(cargo_args)
    argv = [os.path.abspath(cargo) if cargo else "cargo", *args]
    record = {
        "command": argv,
        "status": "unavailable", "ok": False, "durationMs": 0, "exitCode": 127,
        "stdoutDigest": sha256_bytes(b""), "stderrDigest": sha256_bytes(b""),
        "stdoutBytes": 0, "stderrBytes": 0,
    }
    if not cargo:
        return dict(record, reason="missing_cargo")
    if (sys.version_info < (3, 11) or os.name != "posix" or not hasattr(os, "killpg")
            or threading.current_thread() is not threading.main_thread()):
        return dict(record, reason="requires_posix_main_thread_python311")
    flags = args[:args.index("--")] if "--" in args else args
    if (not math.isfinite(timeout) or timeout <= 0 or not flags or flags[0] not in ("check", "test")
            or not {"--offline", "--locked"}.issubset(flags) or flags[0] == "test" and "--lib" not in flags):
        return dict(record, reason="invalid_cargo_request")
    destinations = [i for i, flag in enumerate(flags)
                    if flag == "--target-dir" or flag.startswith("--target-dir=")]
    if destinations:
        index = destinations[0]
        path = flags[index].partition("=")[2] if "=" in flags[index] else next(iter(flags[index + 1:]), "")
        if len(destinations) != 1 or not path or target_dir is not None:
            return dict(record, reason="invalid_destination")
        target_dir = Path(path)
    target = (root / (target_dir or os.environ.get("CARGO_TARGET_DIR") or "target")).resolve()
    build = target if target_dir else (root / (os.environ.get("CARGO_BUILD_BUILD_DIR") or target)).resolve()
    record.update(targetDir=str(target), buildDir=str(build), budgetMs=math.ceil(timeout * 1000))
    if "FSS_BUILD_ADMISSION_DIGEST" in os.environ:
        binding = os.environ["FSS_BUILD_ADMISSION_DIGEST"]
        if not SHA.fullmatch(binding):
            return dict(record, reason="invalid_source_binding")
        record["admissionDigest"] = binding
    try:
        before = _inputs(root, record["command"][0])
    except OSError:
        return dict(record, reason="unreadable_input")
    record.update(before)
    import resource
    cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    streams = _supervise(argv, root, start + timeout, record)
    spent = resource.getrusage(resource.RUSAGE_CHILDREN)
    record.update(userUs=max(0, round((spent.ru_utime - cpu.ru_utime) * 1e6)),
                  systemUs=max(0, round((spent.ru_stime - cpu.ru_stime) * 1e6)))
    reason, rc = record["reason"], record["childExit"]
    if reason == "exited":
        try:
            if rc != 0:
                reason = "child_failed"
            elif before != _inputs(root, record["command"][0]):
                reason = "input_changed"
            elif not _compiled(args, streams, record):
                reason = "incomplete_cargo_evidence"
        except OSError:
            reason = "unreadable_input"
    duration = time.monotonic() - start
    if reason == "exited" and duration >= timeout:
        reason = "timeout"
    ok = reason == "exited"
    code = {"timeout": 124, "cancelled": 130, "launch_failed": 127}.get(reason, 0 if ok else rc or 1)
    record.update(ok=ok, status="passed" if ok else "failed", reason=reason, exitCode=code,
                  durationMs=int(duration * 1000))
    return record

def _proof(record: dict, args: list, identity: dict, basis: str) -> bool:
    def count(key, minimum=0, maximum=sys.maxsize):
        value = record.get(key)
        return type(value) is int and minimum <= value <= maximum

    command = record["command"]
    return (
        record.get("ok") is True and record.get("status") == "passed" and record.get("reason") == "exited"
        and record.get("contractBasisDigest") == basis and SHA.fullmatch(basis)
        and count("exitCode", 0, 0) and count("childExit", 0, 0) and record.get("groupEmpty") is True
        and count("groupId", 1) and count("callerGroup", 1) and record["groupId"] != record["callerGroup"]
        and record.get("signals") == [] and "cancelSignal" not in record and "drainAfter" not in record
        and count("budgetMs", 300000, 300000) and count("durationMs", 0, 299999)
        and count("userUs") and count("systemUs")
        and count("drainMs", 0, record["durationMs"]) and count("stderrBytes", 1, MAX_STREAM)
        and count("stdoutBytes", int(args[0] == "test"), MAX_STREAM)
        and isinstance(command, list) and command[1:] == args
        and Path(command[0]).is_absolute() and Path(command[0]).name == "cargo"
        and all(Path(record[k]).is_absolute() for k in ("targetDir", "buildDir"))
        and all(SHA.fullmatch(record.get(k, "")) for k in ("executableDigest", "stdoutDigest", "stderrDigest",
                                                   "manifestDeltaSha256", "cargoLockSha256", "rustToolchainSha256"))
        and all(record[k] == identity[k] for k in ("cargoLockSha256", "rustToolchainSha256"))
        and ("admissionDigest" not in record or SHA.fullmatch(record["admissionDigest"]))
        and (args[0] == "check" or (qualification_receipt.compiled_tests_passed(record)
                                    and SHA.fullmatch(record["testNamesDigest"])
                                    and count("testsFiltered", 0, sys.maxsize if "--" in args else 0)))
    )


def run_lane_cargo(
    repo_root: Path, args: list, bundle_dir: Path, identity: dict, basis: str,
    execute: bool | None, state: str, findings: list, emit,
) -> tuple[str, dict]:
    """Collect a separate, bounded log before the lane publishes its events and receipt."""
    requested = execute if execute is not None else os.environ.get(
        "FSS_LANE_EXECUTE_CARGO", ""
    ).lower() in ("1", "true", "yes")
    fields = {"cargoRequested": requested}
    path = qualification_receipt.safe_bundle_path(bundle_dir, LOG_NAME)
    if state == "passed" and not requested and (path is None or path.exists()):
        findings.append("unexpected Cargo verification log, use a fresh bundle directory")
        return "failed_cargo_verification", fields
    if state != "passed" or not requested:
        return state, fields
    rec = run_cargo_verification(repo_root, args)
    rec["contractBasisDigest"] = basis
    if secret_leak_scan.scan_for_secret_leaks(rec):
        rec = {"ok": False, "status": "failed", "reason": "redacted_verification"}
    if rec["ok"] and not _proof(rec, args, identity, basis):
        rec.update(ok=False, status="failed", reason="incomplete_witness")
    try:
        if path is None:
            raise ValueError("invalid verification log path")
        raw = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()
        qualification_receipt.atomic_write_bytes(path, raw)
        fields["cargoLogDigest"] = sha256_bytes(raw)
    except (OSError, ValueError):
        rec.update(ok=False, status="failed", reason="log_failed")
    fields["cargoVerification"] = rec
    emit("cargo_rust_verification", "exit_0", f"exit_{rec.get('exitCode')}",
         rec["status"], rec["reason"], cargoLogDigest=fields.get("cargoLogDigest"))
    if not rec["ok"]:
        findings.append(f"compiled Rust {args[0]} failed ({rec['reason']}, exit={rec.get('exitCode')})")
        return "failed_cargo_verification", fields
    return state, fields


def verify_lane_cargo(bundle_dir: Path, receipt: dict, args: list, findings: list) -> None:
    """Validate retained evidence independently of the workspace and producer verdict."""
    try:
        path = qualification_receipt.safe_bundle_path(bundle_dir, LOG_NAME)
        lines = qualification_receipt.read_bundle_bytes(bundle_dir, Path(receipt["eventsLog"]["relativePath"]))
        events = [json.loads(line) for line in lines.splitlines() if line.strip()]
        cargo = [event for event in events if event.get("phase") == "cargo_rust_verification"]
        if receipt.get("cargoRequested") is False:
            if (os.environ.get("FSS_LANE_EXECUTE_CARGO", "").lower() not in ("1", "true", "yes")
                    and "cargoVerification" not in receipt and "cargoLogDigest" not in receipt
                    and not cargo and path is not None and not path.exists()):
                return
        elif receipt.get("cargoRequested") is True and len(cargo) == 1:
            raw = qualification_receipt.read_bundle_bytes(bundle_dir, Path(LOG_NAME), limit=65536)
            record = receipt["cargoVerification"]
            if (sha256_bytes(raw) == receipt.get("cargoLogDigest") == cargo[0].get("cargoLogDigest")
                    and cargo[0].get("actual") == "exit_0" and cargo[0].get("status") == "passed"
                    and raw == (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    and _proof(record, args, receipt["identity"], receipt["contractBasisDigest"])):
                return
    except (OSError, KeyError, ValueError, TypeError, IndexError, AttributeError):
        pass
    findings.append("missing, inconsistent or incomplete Cargo verification evidence")
