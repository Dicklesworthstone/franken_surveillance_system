#!/usr/bin/env python3
"""Check the installed capability index and each declaration against their owners.

This reads a local package only. No test named in an entry is run automatically.
The report verifies the catalog surface, never feature availability or grants.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import tempfile
import time
import tomllib

if __package__:
    from . import package_cli, sheaf_audit
else:
    import package_cli
    import sheaf_audit


ROOT = Path(__file__).resolve().parents[1]
INDEX = "website/public/capabilities.json"
WITNESS = "crates/fss-cli/src/capabilities_witness.rs"
CATALOG_FILES = (
    "crates/fss-cli/src/unified/domains.rs",
    "crates/fss-cli/src/fss_cmd.rs",
    WITNESS,
    "architecture/graph_algorithms.json",
)
TIERS = ("implemented", "partial", "not_implemented")
INDEX_LIMIT = 256 * 1024
CARD_LIMIT = 8192
ROW_LIMIT = 1024
MAX_SECONDS = 120
TREE = package_cli.tree_admission_check


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode(data: object) -> bytes:
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def decode(data: bytes) -> dict:
    value = json.loads(data, object_pairs_hook=sheaf_audit._unique_fields)
    if not isinstance(value, dict):
        raise ValueError("object_required")
    return value


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def pinned_bytes(path: Path, ceiling: int) -> bytes:
    require(path.is_file() and not path.is_symlink(), "unavailable_input")
    with path.open("rb") as stream:
        result = stream.read(ceiling + 1)
    require(0 < len(result) <= ceiling, "input_size")
    return result


def same_json(left: object, right: object) -> bool:
    # Python considers 0 and False equal. Both the badge and admission depend on the type.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def checked_index(public: dict, version: str, toolchain: str) -> dict:
    require(public["schema"] == "fss.website.capabilities.v1"
            and public["source_command"] == "fss capabilities --json"
            and set(public) == {"schema", "source_command", "capabilities_sha256", "capabilities",
                                "catalog_sources_sha256", "badge_summary", "proof_receipts", "honesty_statement"},
            "website_schema")
    index = public["capabilities"]
    require(hmac.compare_digest(digest(encode(index)), public["capabilities_sha256"]), "index_digest")
    require(index["schema"] == "fss.capabilities.v1"
            and index["status"] == "reference_implementation_unqualified"
            and index["qualified"] == [] and public["proof_receipts"] == {}, "unsupported_claim")
    require(index["version"] == version and set(index) == {
        "schema", "version", "status", "buildProvenance", "qualified", *TIERS,
    }, "index_fields")
    badge = {f"{key}_count": len(index[key]) for key in (*TIERS, "qualified")}
    require(same_json(public["badge_summary"], dict(badge, status=index["status"], version=version)), "badge_drift")
    diagnostic = dict(
        schema="fss.build_provenance.v1", package_version=version, toolchain_channel=toolchain,
        source_mode="unbound", binding_status="unbound_diagnostic_only", clean_tree=False,
        git_commit_sha=None, git_tree_sha256=None, manifest_root_sha256=None, admission_receipt_sha256=None,
    )
    require(same_json(index["buildProvenance"], diagnostic), "unbound_record_identity")
    return index


def load_inventory(source: Path) -> tuple[dict, dict, dict]:
    public = decode(pinned_bytes(source / INDEX, INDEX_LIMIT))
    files = {}
    for name in CATALOG_FILES:
        files[name] = digest(pinned_bytes(source / name, 8 << 20))
    require(files == public["catalog_sources_sha256"], "stale_catalog_source")
    manifests = {}
    for name in ("Cargo.toml", "crates/fss-cli/Cargo.toml", "rust-toolchain.toml"):
        raw = pinned_bytes(source / name, 8 << 20)
        files[name] = digest(raw)
        manifests[name] = tomllib.loads(raw.decode())
    files["Cargo.lock"] = digest(pinned_bytes(source / "Cargo.lock", 8 << 20))
    cli = manifests["crates/fss-cli/Cargo.toml"]
    require(cli["package"]["name"] == "fss-cli" and cli["package"]["version"]["workspace"] is True,
            "unclassified_cli_version")
    require(not cli.get("features"), "unclassified_cli_feature_set")
    index = checked_index(public, manifests["Cargo.toml"]["workspace"]["package"]["version"],
                          manifests["rust-toolchain.toml"]["toolchain"]["channel"])
    traces = sheaf_audit.capability_traces(
        (source / WITNESS).read_text(encoding="utf-8"), sheaf_audit.dynamic_capabilities(source)
    )
    require(0 < len(traces) <= ROW_LIMIT, "row_bound")
    for tier in TIERS:
        expected = sorted(key for key, trace in traces.items() if trace["tier"] == tier)
        require(bool(expected) and expected == index[tier], "tier_membership")
    for name in sorted({trace["checkSource"] for trace in traces.values()}):
        path = source / name
        require(path.resolve().is_relative_to(source), "check_source_outside_snapshot")
        files[name] = digest(pinned_bytes(path, 8 << 20))
    return index, traces, files


def check_card(payload: dict, trace: dict, identity: dict) -> None:
    expected = {
        "schema": "fss.capability_evidence.v1",
        **trace,
        "buildProvenance": identity,
        "cargoFeatures": [],
        "validity": "this_build_only",
        "evidenceStatus": "declaration_only",
        "observedScopes": [],
        "qualified": False,
        "grantsAuthority": False,
    }
    require(same_json(payload, expected), "card_mismatch")


@contextmanager
def capture_reply(binary: Path, directory: str, command: list[str], deadline: int, ceiling: int):
    """Share limits and verification while each verifier visibly launches its own probe."""
    start = time.monotonic_ns()
    remaining = (deadline - start) / 1e9
    require(remaining > 0, "time_budget")
    require(binary.is_absolute(), "absolute_binary_required")
    require(command == ["capabilities", "--json"] or (
        len(command) == 4 and command[:3] == ["capabilities", "--json", "--evidence"]
        and 0 < len(command[3]) <= 1024 and not command[3].startswith("-")
    ), "catalog_command_required")
    identity = package_cli.fingerprint(binary)
    argv = (binary, *command)
    with tempfile.TemporaryFile(dir=directory) as stream:
        options = {
            "cwd": directory, "stdin": subprocess.DEVNULL, "stdout": stream,
            "stderr": subprocess.DEVNULL, "check": False, "timeout": min(remaining, 10),
            "env": {"PATH": str(binary.parent), "HOME": directory, "LC_ALL": "C"},
        }

        def checked(result: subprocess.CompletedProcess) -> tuple[bytes, dict]:
            end = time.monotonic_ns()
            require(result.args == argv, "unexpected_command")
            require(result.returncode == 0 and end <= deadline, "command_refused_or_late")
            stream.seek(0)
            raw = stream.read(ceiling + 1)
            require(0 < len(raw) <= ceiling, "output_size")
            require(package_cli.fingerprint(binary) == identity, "binary_changed")
            return raw, {
                "argv": ["fss", *command], "elapsedNs": end - start, "exit": result.returncode,
                "stdoutBytes": len(raw), "stdoutDigest": digest(raw),
            }

        yield argv, options, checked


def observe(binary: Path, directory: str, command: list[str], deadline: int, ceiling: int) -> tuple[dict, dict]:
    with capture_reply(binary, directory, command, deadline, ceiling) as (argv, options, checked):
        raw, measurement = checked(subprocess.run(argv, shell=False, **options))
    return decode(raw), measurement


def check_live_index(index: dict, live: dict, admission: dict | None) -> dict:
    """Compare to a checked diagnostic catalog, binding every field of a packaged build."""
    identity = live["buildProvenance"]
    require(isinstance(identity, dict) and set(identity) == set(index["buildProvenance"]),
            "unknown_identity_fields")
    if admission is None:
        require(same_json(identity, index["buildProvenance"]), "diagnostic_binding")
        expected = index
    else:
        require(admission.get("clean_tree") is True, "snapshot_unadmitted")
        package_cli.check_provenance(admission, {"fss": identity})
        for key in ("package_version", "toolchain_channel"):
            require(identity[key] == index["buildProvenance"][key], "version_mismatch")
        expected = dict(index, buildProvenance={k: identity[k] for k in index["buildProvenance"]})
    require(encode(live) == encode(expected), "different_index")
    return identity


def audit(package: Path, source: Path, diagnostic_pin: str | None, report: dict) -> None:
    source = source.resolve(strict=True)
    package = package.resolve(strict=True)
    index, traces, sources = load_inventory(source)
    binary = package / ("fss" + package_cli.SUFFIX)
    names = {"fss"} if diagnostic_pin is not None else package_cli.OWNERS
    pins = {name: package_cli.fingerprint(package / (name + package_cli.SUFFIX)) for name in names}
    admission = None
    if diagnostic_pin is None:
        admission = TREE.check_tree(source, require_clean=True, verify_manifest_contents=True)
        require(admission["clean_tree"] is True, "snapshot_unadmitted")
        binding = package_cli.verify_installed_binaries(package, admission)
        report["binaryDigests"] = binding["binary_digests"]
    else:
        observed = "sha256:" + package_cli.digest(binary)
        require(hmac.compare_digest(observed, diagnostic_pin), "diagnostic_artifact_changed")
        report["binaryDigests"] = {"fss": observed}
    report["sourceDigests"] = sources
    deadline = time.monotonic_ns() + MAX_SECONDS * 1_000_000_000
    with tempfile.TemporaryDirectory(prefix="fss-capability-index-") as directory:
        live, index_measurement = observe(binary, directory, ["capabilities", "--json"], deadline, INDEX_LIMIT)
        identity = check_live_index(index, live, admission)
        report.update(buildProvenance=identity, index=index_measurement)
        report["semanticDigest"] = digest(encode({k: v for k, v in live.items() if k != "buildProvenance"}))
        rows = []
        for key in sorted(traces):
            report["activeId"] = key
            card, observation = observe(
                binary, directory, ["capabilities", "--json", "--evidence", key], deadline, CARD_LIMIT,
            )
            check_card(card, traces[key], identity)
            rows.append({**traces[key], **observation})
        report.pop("activeId", None)
    if admission is not None:
        package_cli.assert_unchanged_clean_tree(source, admission)
    require((index, traces, sources) == load_inventory(source), "source_changed")
    for name, stamp in pins.items():
        require(package_cli.fingerprint(package / (name + package_cli.SUFFIX)) == stamp, "binary_changed")
    require(len(rows) == len(traces) and bool(rows), "incomplete_run")
    report.update(status="catalog_checked", records=rows, recordCount=len(rows))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True, help="installed directory with all three owners")
    parser.add_argument("--source", type=Path, default=ROOT, help="admitted source for this exact package")
    parser.add_argument("--diagnostic-sha256", help="pin an unbound fss instead of checking an installed package")
    args = parser.parse_args()
    start = time.monotonic_ns()
    report = dict(
        schema="fss.capability_inventory_check.v1", status="refused", qualified=False,
        diagnosticOnly=args.diagnostic_sha256 is not None, recordCount=0,
        commandDeadlineSeconds=MAX_SECONDS,
    )
    try:
        audit(args.package, args.source, args.diagnostic_sha256, report)
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        message = str(exc)
        report["reason"] = message if type(exc) is ValueError and message.isidentifier() else type(exc).__name__
    report["elapsedNs"] = time.monotonic_ns() - start
    print(encode(report).decode())
    return 0 if report["status"] == "catalog_checked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
