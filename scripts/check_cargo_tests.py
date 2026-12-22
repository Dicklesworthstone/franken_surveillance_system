#!/usr/bin/env python3
"""Check a lane's test targets against locked Cargo metadata and unfiltered discovery."""
import json
import os
import re
import subprocess
import sys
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
    observed = parse(execute(run), targets, experiments=experiments)
    verify(discovered, observed, scope, exact=exact, experiments=experiments)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"check_cargo_tests: {exc}")
