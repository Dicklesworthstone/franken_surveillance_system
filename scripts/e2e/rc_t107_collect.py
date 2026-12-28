#!/usr/bin/env python3
"""Run the installed MCP read study on a controlled Linux host.

Use a trusted local Cargo test artifact and retain the output privately.
The daemon supervisor runs inside that artifact. Only the CLI companions
and the independent MCP server run from the installed directory.
"""
import argparse
import json
import os
import platform
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import check_mcp_read_latencies as reader
import package_cli as package
import rust_qual_exec
import tree_admission_check


def record(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def pressure():
    return (str(time.time_ns()) + "\n").encode() + b"".join(
        reader.read(Path("/proc", name))
        for name in ("loadavg", "pressure/cpu", "pressure/io", "pressure/memory"))


def run_trial(path, suite, installed, admission):
    path.mkdir(mode=0o700)
    (path / "reports").mkdir()
    argv = ["/usr/bin/time", "--verbose", "--output", str(path / "resources"),
            "/usr/bin/env", "-i", "LC_ALL=C", "HOME=" + str(path), "PATH=" + str(installed),
            "FSS_MCP_READ_REPORTS=" + str(path / "reports"), "FSS_MCP_READ_PACKAGE=" + str(installed),
            str(suite), "--test-threads=1", "--nocapture"]
    record(path / "pre", pressure())
    work = {}
    streams = rust_qual_exec._supervise(argv, ROOT, time.monotonic() + 300, work)
    record(path / "post", pressure())
    record(path / "work.json", reader.encode(work))
    # Streams are captured separately so libtest progress cannot split a sample.
    record(path / "output.log", streams["stdout"] + b"\n" + streams["stderr"])
    code = work["childExit"]
    record(path / "exit", f"{code}\n".encode())
    reader.require(work["reason"] == "exited" and work["groupEmpty"] and not work["signals"]
                   and code in (0, 101), "workload failed to drain normally")
    [build] = [line.removeprefix(b"MCP_READ_BUILD ") for line in streams["stderr"].splitlines()
               if line.startswith(b"MCP_READ_BUILD ")]
    package.check_provenance(admission, {"fss": reader.parse(build)})
    report, _ = reader.trial(path)
    print(path.name, report["verdict"], report["latency"]["reads"]["p99Us"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True, help="trusted mcp_14_ops_adversarial_e2e executable")
    parser.add_argument("--suite-sha256", required=True, help="64 hex digits from the release build")
    parser.add_argument("--installed", type=Path, required=True)
    parser.add_argument("--condition", choices=("idle", "busy", "diagnostic"), required=True)
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("dest", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.dest.absolute()
    suite, installed = args.suite.absolute(), args.installed.resolve(strict=True)
    reader.require(1 <= args.count <= 100 and (args.count >= 10 or args.condition == "diagnostic"),
                   "invalid trial count")
    paths = [suite, *(installed / k for k in ("fss", "fss-mcp", "fss-daemon", "fss-event", "fss-file"))]
    pins = [package.fingerprint(path) for path in paths]
    reader.require(pins[1] == pins[4] == pins[5] and len({p[:2] for p in pins}) == 4,
                   "expected the installed multicall hardlinks and separate owners")
    digests = [package.digest(path) for path in paths[:4]]
    reader.require(digests[0] == args.suite_sha256, "foreign harness")
    admission = tree_admission_check.check_tree(ROOT, require_clean=True, verify_manifest_contents=True)
    reader.require(admission["clean_tree"], "expected a clean build source")
    package.verify_installed_binaries(installed, admission)
    source = admission["git_commit_sha"] or admission["manifest_root_sha256"]
    root.mkdir(mode=0o700)
    record(root / "owners.sha256", "".join(f"{d}  {name}\n" for d, name in zip(
        digests, ("harness", "fss", "fss-mcp", "fss-daemon"), strict=True)).encode())
    cpu = Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0]
    model = next((s.split(":", 1)[1].strip() for s in cpu.splitlines() if s.startswith("model name")), None)
    record(root / "host", reader.encode(dict(os=platform.release(), machine=platform.machine(), cpu=model,
                                             affinity=sorted(os.sched_getaffinity(0)))))

    def unchanged():
        reader.require(pins == [package.fingerprint(path) for path in paths], "executable changed")

    for n in range(1, args.count + 1):
        unchanged()
        run_trial(root / f"trial-{n}", suite, installed, admission)
        unchanged()
    package.assert_unchanged_clean_tree(ROOT, admission)
    reader.require(digests == [package.digest(path) for path in paths[:4]], "program digest changed")
    started = time.monotonic_ns()
    result = reader.study(root, source, args.condition, minimum=args.count)
    result["readerNs"] = time.monotonic_ns() - started
    record(root / "study.json", reader.encode(result))
    print(json.dumps(dict(source=source, digest=result["digest"], passed=result["passed"], trials=args.count)))
    return 0 if result["passed"] == args.count else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, OSError, TypeError, KeyError, ArithmeticError):
        print("MCP read study incomplete. Inspect the local trial evidence.", file=sys.stderr)
        sys.exit(2)
