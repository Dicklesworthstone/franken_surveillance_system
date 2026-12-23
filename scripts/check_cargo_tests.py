#!/usr/bin/env python3
"""Check selected Cargo test targets, discovered cases and retained campaign outcomes."""
import hashlib
import json
import os
import re
import subprocess
import sys
from decimal import Decimal, DecimalException
from pathlib import Path

HARNESS = re.compile(r"^\s*Running (unittests )?(.+?\.rs) \(")


def timing_experiments(package, targets):
    # The production executor includes an opt-in release benchmark in this
    # harness. Its timings are never conformance gates (see matmul_tests.rs).
    target = "test:onnx_attention_execution"
    if package == "fss-model-ir" and target in targets:
        return {target: {"optimized_executor::matmul_tests::profile_matmul_same_binary"}}
    return {}


def resolve_targets(metadata, package, selectors):
    """Bind Cargo's printed harness paths to one package and explicit target kinds."""
    owners = [p for p in metadata["packages"] if p["name"] == package]
    if len(owners) != 1:
        raise ValueError(f"missing or ambiguous package {package}")
    owner = owners[0]
    paths = {}
    for kind, name in selectors:
        matches = [t for t in owner["targets"] if t["kind"] == [kind]
                   and (kind == "lib" or t["name"] == name)]
        if len(matches) != 1 or not matches[0].get("test", True):
            raise ValueError(f"missing or ambiguous test target {package} {kind} {name}")
        path = Path(matches[0]["src_path"]).relative_to(Path(owner["manifest_path"]).parent)
        key = (kind != "test", path.as_posix())
        label = "lib" if kind == "lib" else f"{kind}:{name}"
        if key in paths or label in paths.values():
            raise ValueError(f"duplicate harness in {package}: {label}")
        paths[key] = label
    return paths


def parse(text, targets, *, listing=False, experiments=None):
    if not isinstance(targets, dict):
        paths = {(name == "lib", "src/lib.rs" if name == "lib" else f"tests/{name}.rs"): name
                 for name in targets}
    else:
        paths = targets
        targets = list(paths.values())
    results = {}
    current = None
    captured = False
    lines = text.splitlines()
    # Some remote runners drain libtest stdout before Cargo stderr. Only
    # one declared target and one real header permit an unambiguous match.
    if len(paths) == 1:
        headers = [i for i, line in enumerate(lines) if HARNESS.match(line)]
        if len(headers) != 1:
            raise ValueError("expected exactly one Cargo harness header")
        lines.insert(0, lines.pop(headers[0]))
    for line in lines:
        # libtest prints captured output after the result lines with --show-output.
        # A test printing another test's name must never supply a missing assertion.
        if current and not listing and line == "successes:":
            captured = True
        if captured and not line.startswith("test result:"):
            continue
        header = HARNESS.match(line)
        if header:
            path = header[2].replace("\\", "/")
            name = paths.get((bool(header[1]), path))
            if current or name is None or name in results:
                raise ValueError(f"unexpected or overlapping harness {path}")
            current, names, ignored, started = name, set(), set(), None
        elif current:
            item = re.fullmatch(r"(.+): test" if listing else r"test (.+) \.\.\. ok", line)
            if item:
                if item[1] in names or item[1] in ignored:
                    raise ValueError(f"duplicate assertion in {current}")
                names.add(item[1])
            elif skipped := re.fullmatch(r"test (.+) \.\.\. ignored(?:, .*)?", line):
                if listing or skipped[1] in names or skipped[1] in ignored:
                    raise ValueError(f"unexpected ignored assertion in {current}")
                ignored.add(skipped[1])
            elif count := re.fullmatch(r"running (\d+) tests?", line):
                if listing or started is not None:
                    raise ValueError(f"unexpected test count for {current}")
                started = int(count[1])
            elif listing and (total := re.fullmatch(r"(\d+) tests?, 0 benchmarks", line)):
                if not names or len(names) != int(total[1]):
                    raise ValueError(f"empty or incomplete discovery for {current}")
                results[current] = names
                current = None
            elif not listing and line.startswith("test result:"):
                passed = re.match(r"test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; "
                                  r"0 measured; (\d+) filtered out;", line)
                if (not names or not passed or len(names) + len(ignored) != started
                        or len(names) != int(passed[1]) or len(ignored) != int(passed[2])
                        or ignored != (experiments or {}).get(current, set())):
                    raise ValueError(f"empty, failed, ignored or incomplete execution of {current}")
                results[current] = (names, int(passed[3]))
                current = None
                captured = False
        elif line.startswith("test result:") or re.fullmatch(r"\d+ tests?, \d+ benchmarks?", line):
            raise ValueError("unexpected extra test summary")
    if current or not results or results.keys() != set(targets) or len(targets) != len(results):
        raise ValueError(f"missing, duplicate or unfinished harness in {targets}")
    return results


def selection(available, scope, exact):
    if exact:
        return {exact} & available
    return {name for name in available if name.startswith(scope)}


def verify(discovered, observed, scope, *, exact=None, experiments=None):
    if discovered.keys() != observed.keys():
        raise ValueError("discovery and execution targeted different harnesses")
    for target, available in discovered.items():
        selected = selection(available, scope, exact)
        probes = (experiments or {}).get(target, set())
        expected = selected - probes
        if not probes <= selected or not expected or observed.get(target) != (expected, len(available) - len(selected)):
            raise ValueError(f"test selection does not match {target} {exact or scope!r}")


def _unique_fields(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("duplicate field")
        record[key] = value
    return record


def _u64(value):
    return type(value) is int and 0 <= value < 2**64


def _check_stage_costs(row):
    # Elapsed time can have fractional milliseconds. Preserve decimal input
    # through the bound check, including values that round to zero in binary.
    ms = row.get("wall_time_ms")
    if not _u64(row.get("peak_bytes")) or not (
        _u64(ms) or (isinstance(ms, Decimal) and ms.is_finite() and 0 <= ms <= 2**64 - 1)
    ):
        raise ValueError("invalid campaign cost")


def _check_stage_fields(row, seed, case):
    fields = {"case", "seed", "source_digest", "fixture_digest", "generations",
              "expected_disposition", "observed_disposition", "wall_time_ms", "peak_bytes",
              "leaked_obligations", "exit_identity", "replay_command"}
    generations = row.get("generations")
    if seed == 35035:
        counters = {"cold_first_query_us", "warm_query_us", "excluded_uncommitted_tail_bytes"}
        if not case.startswith("external_"):
            counters.update(("replayed_tail_batches", "replayed_bytes", "duplicate_attempts"))
        fields.update(counters)
        ordinals = {"checkpoint_ordinal", "commit_fence_ordinal", "verified_ordinal"}
        if (not isinstance(generations, dict) or generations.keys() != ordinals
                or not all(_u64(value) for value in generations.values())
                or not all(_u64(row.get(key)) for key in counters)):
            raise ValueError("invalid recovery accounting")
    elif not isinstance(generations, str) or not generations.strip():
        raise ValueError("invalid campaign generations")
    if seed == 36036:
        # rc_t36_evidence.validate also recaptures the source and executable.
        fields.update(("schema", "basis", "executable"))
    if row.keys() != fields or not _u64(row["seed"]) or row["seed"] != seed:
        raise ValueError("invalid campaign fields or seed")
    if not _u64(row["leaked_obligations"]) or row["leaked_obligations"] != 0:
        raise ValueError("invalid campaign obligation count")
    for field in ("source_digest", "fixture_digest"):
        if not isinstance(row[field], str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", row[field]):
            raise ValueError("invalid campaign digest")


def _stage_replay(seed, case, selection):
    if seed == 41041:
        return ("cargo test -p fss-reference --test scenario_receipt_verifier_contract "
                f"{case} --locked --offline")
    prefix = "bash " if seed in (35035, 36036) else ""
    return f"{prefix}scripts/e2e/rc_t{seed // 1000}_contract.sh {selection}"


STEP_MARKER = "[fss.campaign.cargo.v1] "


def _stage_bytes(path):
    limit = 4 << 20
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("campaign stage file exceeds limit")
    return data


def campaign_step(package, targets, scope, before, after):
    """Record only the lines appended by this verified Cargo invocation."""
    if not after.startswith(before) or (after and not after.endswith(b"\n")):
        raise ValueError("expected complete append-only stage records")
    # Test threads may complete in either order. Frame every line, including
    # blank lines, to keep omissions and boundary changes observable.
    delta = after[len(before):]
    lines = delta.split(b"\n")[:-1]
    fingerprint = hashlib.sha256()
    for line in sorted(lines):
        fingerprint.update(line + b"\n")
    return STEP_MARKER + json.dumps({
        "package": package, "targets": list(targets), "scope": scope,
        "rows": len(lines), "sha256": fingerprint.hexdigest(),
    }, separators=(",", ":"))


def read_campaign_stages(lines, log, expected, seed, canaries, *, steps, selection="--working-tree"):
    """Verify each stage once against the runner's independent contract.

    A reported byte counter can describe a fixture or work volume. Checking its
    shape cannot establish a measured memory peak or qualify a service level.
    """
    if any(marker in log for marker in canaries):
        raise ValueError("protected content in campaign log")
    forbidden = (*canaries, "\xff\xd8\xff", "JFIF")
    records = {}
    rows = []
    for line in lines:
        if len(line) > 65536 or any(marker in line for marker in forbidden):
            raise ValueError("oversized or protected campaign row")
        try:
            row = json.loads(line, object_pairs_hook=_unique_fields, parse_float=Decimal,
                             parse_constant=lambda _: None)
            decoded = json.dumps(row, ensure_ascii=False, default=str)
        except (ValueError, DecimalException, RecursionError):
            raise ValueError("invalid campaign JSON") from None
        if not isinstance(row, dict) or any(marker in decoded for marker in forbidden):
            raise ValueError("invalid or protected campaign row")
        case = row.get("case")
        if not isinstance(case, str) or case not in expected or case in records:
            raise ValueError("unexpected or duplicate campaign case")
        _check_stage_costs(row)
        _check_stage_fields(row, seed, case)
        disposition, identity = expected[case]
        if (row["expected_disposition"] != disposition or row["observed_disposition"] != disposition
                or row["exit_identity"] != identity):
            raise ValueError("wrong campaign outcome or exit identity")
        if row["replay_command"] != _stage_replay(seed, case, selection):
            raise ValueError("wrong campaign replay command")
        records[case] = (line.removesuffix("\n") + "\n").encode()
        rows.append(row)
    if not rows or records.keys() != expected.keys():
        raise ValueError("missing campaign case")
    if sorted(case for _, _, _, cases in steps for case in cases) != sorted(records):
        raise ValueError("incomplete campaign execution contract")
    required = [
        campaign_step(package, targets, scope, b"", b"".join(records[case] for case in cases))
        for package, targets, scope, cases in steps
    ]
    if [line for line in log.splitlines() if line.startswith(STEP_MARKER)] != required:
        raise ValueError("campaign execution does not match recorded stages")
    return rows


def execute(argv):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors="replace", env={**os.environ, "CARGO_TERM_COLOR": "never"})
    print(result.stdout, end="", flush=True)
    if result.returncode:
        raise SystemExit(result.returncode if result.returncode > 0 else 128 - result.returncode)
    return result.stdout


def main(argv):
    # Filters belong after -- so discovery always sees the complete test target.
    index = argv.index("--") if "--" in argv else len(argv)
    command, args = argv[:index], argv[index + 1:]
    tool = 2 if len(command) > 1 and re.fullmatch(r"\+[\w.-]+", command[1]) else 1
    if command[:1] != ["cargo"] or command[tool:tool + 1] != ["test"]:
        raise ValueError("expected cargo test with an optional pinned toolchain")
    scope, exact = "", None
    if args[:1] == ["--exact"]:
        if len(args) != 2 or not re.fullmatch(r"\w+(?:::\w+)*", args[1]):
            raise ValueError("expected one fully qualified test name")
        exact, args = args[1], []
    elif args and not args[0].startswith("-"):
        scope, args = args[0], args[1:]
        if not re.fullmatch(r"(?:\w+::)+", scope):
            raise ValueError("expected a module prefix ending in ::")
    if args not in ([], ["--show-output"], ["--test-threads=1"]):
        raise ValueError("unsupported libtest flags")
    package = None
    selectors = []
    options = iter(command[tool + 1:])
    for arg in options:
        if arg == "--lib":
            selectors.append(("lib", None))
        elif arg in ("-p", "-j", "--test", "--bin"):
            value = next(options, "")
            if not re.fullmatch(r"[\w][\w-]*", value):
                raise ValueError(f"invalid value for {arg}")
            if arg == "-p":
                if package is not None:
                    raise ValueError("expected a single package")
                package = value
            elif arg in ("--test", "--bin"):
                selectors.append((arg[2:], value))
        elif arg not in ("--offline", "--locked", "--release", "--no-fail-fast"):
            raise ValueError(f"unexpected argument in unfiltered discovery: {arg}")
    if not package or not selectors or len(set(selectors)) != len(selectors):
        raise ValueError("expected one package and distinct explicit test targets")
    if (scope or exact) and len(selectors) != 1:
        raise ValueError("filters need one explicit target")
    if not {"--locked", "--offline"}.issubset(command):
        raise ValueError("expected --locked --offline")
    metadata = subprocess.check_output([*command[:tool], "metadata", "--locked", "--offline",
                                        "--no-deps", "--format-version", "1"], timeout=60)
    targets = resolve_targets(json.loads(metadata), package, selectors)
    stages = os.environ.get("FSS_CAMPAIGN_STAGES")
    if stages:
        prior = _stage_bytes(stages)
    discovered = parse(execute([*command, "--", "--list"]), targets, listing=True)
    experiments = {} if scope or exact else timing_experiments(package, discovered)
    for target, names in discovered.items():
        probes = experiments.get(target, set())
        if not probes <= names:
            raise ValueError(f"missing declared timing experiment for {target}")
        if probes:
            print(f"expected ignored {package} {target} ({len(probes)}): {', '.join(sorted(probes))}", flush=True)
        selected = sorted(selection(names, scope, exact) - probes)
        if not selected:
            raise ValueError(f"empty selection for {target} {exact or scope!r}")
        print(f"expected {package} {target} ({len(selected)}): {', '.join(selected)}", flush=True)
    # Bare libtest filters match substrings, including unrelated nested modules.
    run = [*command, "--", "--exact", *selected, *args] if scope or exact else argv
    if stages and _stage_bytes(stages) != prior:
        raise ValueError("discovery changed campaign stages")
    observed = parse(execute(run), targets, experiments=experiments)
    verify(discovered, observed, scope, exact=exact, experiments=experiments)
    if stages:
        print(campaign_step(package, targets.values(), scope or exact or "", prior,
                            _stage_bytes(stages)), flush=True)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"check_cargo_tests: {exc}")
