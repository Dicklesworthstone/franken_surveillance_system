#!/usr/bin/env python3
"""File publication and Cargo selection faults. Product lanes exercise the real programs."""
import contextlib
import hashlib
import hmac
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from agent_hydration_profile_checker import (  # noqa: E402
    basis_fixture, canonical_digest, canonical_text, sha,
)
from agent_operation_registry_checker import OPERATIONAL_PROFILE, OPERATIONAL_RESOURCES  # noqa: E402
from media_hydration_profile_checker import check as media_basis_fields  # noqa: E402
from package_cli import (  # noqa: E402
    build_environment, check_provenance, companion_names, fingerprint, install, parse_args,
)
from verify_agent_reply import Catalog, Reader, Rejected, strict_json  # noqa: E402

SUFFIX = ".exe" if os.name == "nt" else ""
FINISHED = {"reason": "build-finished", "success": True}


class CliPackaging(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.build = Path(tmp.name) / "build output"
        self.build.mkdir()
        self.dest = Path(tmp.name) / "install"
        self.artifacts = []
        for name in ("fss", "fss-daemon", "fss-mcp"):
            file = self.build / (name + SUFFIX)
            file.write_text(name)
            file.chmod(0o755)
            owner = "fss-daemon" if name == "fss-daemon" else "fss-cli"
            self.artifacts.append({
                "reason": "compiler-artifact",
                "manifest_path": str(ROOT / "crates" / owner / "Cargo.toml"),
                "target": {"name": name, "kind": ["bin"]},
                "executable": str(file),
            })

    def package(self, messages, *aliases, success=False):
        check = contextlib.nullcontext() if success else self.assertRaises((ValueError, OSError))
        with check, contextlib.redirect_stderr(io.StringIO()):
            install(self.dest, aliases, map(json.dumps, messages))

    def test_missing_or_misdirected_companion(self):
        src = ROOT / "crates/fss-cli/src"
        registry = (src / "multicall.rs").read_text()
        dispatch = (src / "legacy_bins.rs").read_text()
        (self.build / "multicall.rs").write_text(registry)
        for changed in (dispatch.replace('"fss-file"', '"fss-missing"'),
                        dispatch.replace('Some(fss_file::main())', 'Some(fss_event::main())'),
                        dispatch.replace('"fss-file" =>', '// "fss-file" =>')):
            (self.build / "legacy_bins.rs").write_text(changed)
            with self.assertRaises(ValueError):
                companion_names(self.build)

    def test_fresh_install_and_rollback(self):
        (self.build / ("fss-file" + SUFFIX)).write_text("stale")
        self.package([*self.artifacts, FINISHED], success=True)
        main = self.dest / ("fss" + SUFFIX)
        self.assertEqual(len(list(self.dest.iterdir())), 49)
        self.assertEqual(sum(item.samefile(main) for item in self.dest.iterdir()), 47)
        self.assertEqual((self.dest / ("fss-file" + SUFFIX)).resolve().name, "fss-file" + SUFFIX)
        Path(self.artifacts[0]["executable"]).write_text("replacement")
        self.package([*self.artifacts, FINISHED])
        self.assertEqual(main.read_text(), "fss")
        self.assertEqual((self.dest / ("fss-mcp" + SUFFIX)).read_text(), "fss-mcp")

    def test_lane_uses_only_selected_names(self):
        self.package([self.artifacts[0], FINISHED], "fss-probe", success=True)
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"fss" + SUFFIX, "fss-probe" + SUFFIX})

    def test_reader_build_requires_both_programs_and_no_daemon(self):
        main, _, mcp = self.artifacts
        with self.assertRaises(ValueError):
            install(self.dest, [], map(json.dumps, [main, FINISHED]), readers=True)
        with contextlib.redirect_stderr(io.StringIO()):
            install(self.dest, [], map(json.dumps, [mcp, main, FINISHED]), readers=True)
        self.assertEqual({p.name for p in self.dest.iterdir()}, {"fss" + SUFFIX, "fss-mcp" + SUFFIX})

    def test_reader_command_preserves_the_test_separator_and_child_options(self):
        child = ["cargo", "test", "--test", "reader", "--", "--nocapture", "case one"]
        options = ["--build", "debug", "--readers", str(self.dest), "--alias", "fss-file"]
        args = parse_args([*options, "--reader-command", *child])
        self.assertEqual(args.dest, self.dest)
        self.assertEqual(args.alias, ["fss-file"])
        self.assertEqual(args.reader_command, child)
        self.assertEqual(parse_args(options).reader_command, [])
        with contextlib.redirect_stderr(io.StringIO()):
            for invalid in ([*options, "--reader-command"], [str(self.dest), "--reader-command", *child]):
                with self.assertRaises(SystemExit):
                    parse_args(invalid)

    def test_reader_environment_cannot_inherit_git_fields_in_an_archive(self):
        report = dict(source_kind="archive_snapshot", clean_tree=True,
                      manifest_root_sha256="sha256:" + "4" * 64)
        stale = {"FSS_BUILD_GIT_COMMIT": "a" * 40, "FSS_BUILD_GIT_TREE": "b" * 40,
                 "FSS_BUILD_SOURCE_MODE": "git_checkout", "FSS_BUILD_ADMISSION_DIGEST": "old",
                 "CARGO_NET_OFFLINE": "true"}
        actual = build_environment(report, stale)
        self.assertNotIn("FSS_BUILD_GIT_COMMIT", actual)
        self.assertNotIn("FSS_BUILD_GIT_TREE", actual)
        self.assertEqual(actual["FSS_BUILD_SOURCE_MODE"], "archive_snapshot")
        self.assertEqual(actual["CARGO_NET_OFFLINE"], "true")
        self.assertNotEqual(actual["FSS_BUILD_ADMISSION_DIGEST"], "old")
        self.assertEqual(stale["FSS_BUILD_ADMISSION_DIGEST"], "old")

    def test_reader_identity_must_agree_with_the_source_and_each_other(self):
        report = dict(source_kind="git_checkout", clean_tree=False, git_commit_sha="4" * 40,
                      git_tree_sha256="5" * 40, manifest_root_sha256="sha256:" + "6" * 64)
        admission = build_environment(report, {})["FSS_BUILD_ADMISSION_DIGEST"]
        reader = dict(schema="fss.build_provenance.v1", source_mode="git_checkout",
                      clean_tree=False, git_commit_sha=report["git_commit_sha"],
                      git_tree_sha256=report["git_tree_sha256"],
                      manifest_root_sha256=report["manifest_root_sha256"],
                      binding_status="dirty_diagnostic_only", admission_receipt_sha256=admission)
        check_provenance(report, {"fss": reader, "fss-mcp": reader})
        for invalid in ({}, {"fss-mcp": reader}, {"fss": reader, "fss-daemon": reader}):
            with self.assertRaisesRegex(ValueError, "PROVENANCE"):
                check_provenance(report, invalid)
        for key in reader:
            changed = {**reader, key: "foreign"}
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, "PROVENANCE"):
                check_provenance(report, {"fss": reader, "fss-mcp": changed})
        for changed in (dict(reader, admission_receipt_sha256="sha256:" + "1" * 64),
                        dict(reader, git_tree_sha256="7" * 40), dict(reader, clean_tree=0),
                        dict(reader, clean_tree=True), dict(reader, manifest_root_sha256=None),
                        dict(reader, binding_status="clean_git"), None, {}):
            with self.assertRaisesRegex(ValueError, "PROVENANCE"):
                check_provenance(report, {"fss": changed, "fss-mcp": changed})

    def test_refuse_unknown_or_duplicate_alias(self):
        for args in (["../escape"], ["fss-mcp"], ["fss-file"] * 2):
            self.package([self.artifacts[0], FINISHED], *args)
            self.assertFalse(self.dest.exists())

    def test_incomplete_failed_duplicate_or_misdirected_build(self):
        main, *others = self.artifacts
        for rows in ([], [None], [main, FINISHED], self.artifacts,
                     [*self.artifacts, dict(FINISHED, success=False)],
                     [*self.artifacts, main, FINISHED], [*self.artifacts, FINISHED, main],
                     [dict(main, manifest_path=others[0]["manifest_path"]), *others, FINISHED],
                     [dict(main, executable=others[0]["executable"]), *others, FINISHED],
                     [dict(main, target={"name": "fss", "kind": ["test"]}), *others, FINISHED]):
            self.package(rows)
            self.assertFalse(self.dest.exists())

    def test_missing_file_never_publishes_partial_directory(self):
        self.build.joinpath("fss-mcp" + SUFFIX).rename(self.build / "moved")
        self.package([*self.artifacts, FINISHED])
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.build.parent.iterdir()), [self.build])

    def test_changed_artifact_between_messages(self):
        def messages():
            yield self.artifacts[0]
            Path(self.artifacts[0]["executable"]).write_text("other build")
            yield from self.artifacts[1:]
            yield FINISHED
        self.package(messages())
        self.assertFalse(self.dest.exists())

    def test_empty_or_same_binary_under_two_names(self):
        main, daemon, _ = [Path(row["executable"]) for row in self.artifacts]
        daemon.write_bytes(b"")
        self.package([*self.artifacts, FINISHED])
        daemon.rename(self.build / "saved")
        os.link(main, daemon)
        self.package([*self.artifacts, FINISHED])
        self.assertFalse(self.dest.exists())

    @unittest.skipUnless(os.name == "posix", "requires executable shell scripts")
    def test_unsuccessful_producer_after_success_message(self):
        messages = "\n".join(map(json.dumps, [*self.artifacts, FINISHED])) + "\n"
        cargo = self.build / "cargo"
        cargo.write_text("#!/bin/sh\nprintf %s " + shlex.quote(messages) + "\nexit 17\n")
        cargo.chmod(0o755)
        for args in ([], ["--build", "debug"]):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, ROOT / "scripts/package_cli.py", self.dest, *args],
                                        input=messages, capture_output=True, text=True, timeout=10,
                                        env={**os.environ, "PATH": str(self.build)})
                self.assertNotEqual(result.returncode, 0)
                if args:
                    self.assertIn("17", result.stderr)
                self.assertFalse(self.dest.exists())

    @unittest.skipUnless(os.name == "posix", "requires executable shell scripts")
    def test_changed_installed_identity_during_help_is_refused(self):
        # This executable and all its hardlinks live in the private fixture.
        # Change only its length during the first invocation.
        Path(self.artifacts[0]["executable"]).write_text(
            '#!/bin/sh\nprintf "\\n" >> "$0"\nexit 0\n')
        self.package([*self.artifacts, FINISHED], success=True)
        with self.assertRaisesRegex(ValueError, "changed during probe"):
            check_installed(self.dest)

    @unittest.skipUnless(os.name == "posix", "requires executable shell scripts")
    def test_generic_help_is_not_dispatch(self):
        Path(self.artifacts[0]["executable"]).write_text(
            "#!/bin/sh\necho " + " ".join(companion_names()) + "\n")
        self.package([*self.artifacts, FINISHED], success=True)
        with self.assertRaisesRegex(ValueError, "help"):
            check_installed(self.dest)


class OfflineReader(unittest.TestCase):
    def test_every_frozen_field_is_bound(self):
        bases = installed_bases()
        check_bases(bases[::-1])
        for index, row in enumerate(bases):
            for field in row:
                incomplete = row.copy()
                del incomplete[field]
                for wrong in (incomplete, {**row, field: "changed"}, dict(row, extra=True)):
                    with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                        check_bases([*bases[:index], wrong, *bases[index + 1:]])
        mixed = dict(bases[1], schemaCatalogDigest=bases[0]["schemaCatalogDigest"])
        for invalid in ([bases[0]] * len(bases), bases[:3], bases[:-1], [*bases, bases[0]],
                        [bases[0], mixed, *bases[2:]], [*bases[:-1], bases[3]]):
            with self.assertRaises(ValueError):
                check_bases(invalid)

    def test_ambiguous_or_invalid_json(self):
        for bad in (b'{"a":{"key":0,"key":1}}', b'1e999', b'NaN', b'"\\ud800"', b'"\xff"'):
            with self.assertRaises(ValueError):
                strict_json(bad)

    def test_no_resolution_outside_the_advertised_map(self):
        root = "https://franken-surveillance-system.invalid/schemas/"
        sensor = "https://franken-surveillance-system.dev/schemas/sensor_capsule.v1.json"
        name = "agent_response_envelope.v1.json"

        def resource(filename, doc, base):
            source = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema", **doc})
            return {"name": filename, "source": source, "baseUri": base,
                    "uris": sorted({base, root + filename}),
                    "digest": "sha256:" + hashlib.sha256(source.encode()).hexdigest()}

        def envelope(ref):
            return resource(name, {"$id": "schemas/" + name, "$ref": ref}, root + name)

        def catalog(*rows):
            return Catalog({"format": "fss.offline-schema-bundle/1", "registryDigest": "sha256:" + "0" * 64,
                            "contractBases": frozen_bases(), "resources": list(rows)})

        child = resource("sensor_capsule.v1.json", {"$id": sensor, "$defs": {"a/b~": {"$ref": "#"}},
                                                    "anyOf": [True]}, sensor)
        parent = envelope("sensor_capsule.v1.json#/$defs/a~1b~0")
        self.assertEqual(catalog(parent, child).bindings, catalog(child, parent).bindings)
        self.assertIs(catalog(envelope("sensor_capsule.v1.json#/anyOf/0"), child).edges[0][2], True)
        for rows in ((parent,), (parent, child, child), (parent, dict(child, uris=[sensor])),
                     (parent, dict(child, source=child["source"] + " ")),
                     (parent, dict(child, uris=child["uris"] + [root + name]))):
            with self.assertRaises(Rejected):
                catalog(*rows)
        for ref in (sensor, "file:///sensor_capsule.v1.json", "../sensor_capsule.v1.json",
                    "sensor_capsule.v1.json#/$defs/a~2b", "sensor_capsule.v1.json#/$id",
                    "sensor_capsule.v1.json#/anyOf/00", "sensor_capsule.v1.json#/%24defs"):
            with self.subTest(ref=ref), self.assertRaises(Rejected):
                catalog(envelope(ref), child)

    def test_pin_checked_before_parsing(self):
        with self.assertRaisesRegex(Rejected, "pin mismatch"):
            Reader(b"torn", "0" * 64)


def frozen_bases():
    """Read the three original FSSBAS01 fixtures independently of the installed producer."""
    def decode(filename):
        raw = (ROOT / "tests/fixtures" / filename).read_bytes()
        payload = raw[16:-32]
        if basis_fixture(payload) != raw:
            raise ValueError("invalid contract basis fixture")
        stream = io.BytesIO(payload)

        def take(size):
            if size > len(payload) or len(data := stream.read(size)) != size:
                raise ValueError("truncated contract basis")
            return data

        def text():
            return take(int.from_bytes(take(8), "big")).decode("utf-8")

        def digest():
            if take(1) != b"\x01":
                raise ValueError("unknown digest type")
            return "sha256:" + take(32).hex()

        row = {"schema": "fss.agent_contract_basis.v1", "semanticProtocol": text(),
               "schemaCatalogDigest": digest(), "ontologyGenerationId": text()}
        for name in ("operation", "view", "capability", "error", "cost"):
            row[name + "RegistryDigest"] = digest()
        row["producerReleaseId"] = text()
        if stream.read() != b"\x00":
            raise ValueError("unexpected nightly or trailing bytes")
        row["acceptedNightly"] = None
        return row

    return [decode(name) for name in ("contract_basis_v4.bin", "contract_basis_probe_v3.bin",
                                      "contract_basis_event_hydration_v2.bin")]


def installed_bases():
    original = frozen_bases()
    base = original[0]
    catalog = sha(canonical_text("fss.agent_operational_schema_catalog.v1")
                  + canonical_digest(base["schemaCatalogDigest"])
                  + b"".join(canonical_text(name) + canonical_digest(sha((ROOT / name).read_bytes()))
                             for name in OPERATIONAL_RESOURCES))
    operations = sha(canonical_text("fss.agent_operational_profile.v1")
                     + canonical_digest(base["operationRegistryDigest"])
                     + canonical_digest(sha((ROOT / OPERATIONAL_PROFILE).read_bytes())))
    return [*original, *(dict(base, **changes) for changes in media_basis_fields(ROOT)),
            dict(base, schemaCatalogDigest=catalog, operationRegistryDigest=operations)]


def check_bases(bases):
    expected = installed_bases()
    if (not isinstance(bases, list) or len(bases) != len(expected)
            or any(bases.count(row) != 1 for row in expected)):
        raise ValueError("installed contract bases differ from frozen fixtures")


def check_schema_bundle(bundle):
    """Verify installed bytes and recompute retrieval aliases from the source registry."""
    def matches(raw, claimed):
        expected = "sha256:" + hashlib.sha256(raw).hexdigest()
        return isinstance(claimed, str) and claimed.isascii() and hmac.compare_digest(expected, claimed)

    registry = (ROOT / "registries/SCHEMAS.md").read_bytes()
    names = sorted(re.findall(rb"`schemas/([a-zA-Z0-9_.-]+\.json)`", registry))
    names = [name.decode("ascii") for name in names]
    resources = bundle["resources"]
    if (bundle["format"] != "fss.offline-schema-bundle/1" or not names
            or not matches(registry, bundle["registryDigest"])
            or [row["name"] for row in resources] != names):
        raise ValueError("installed schema registry mismatch")
    check_bases(bundle["contractBases"])
    for key, path in [("agentOperations", "architecture/agent_operations.json"),
                      ("operationCrosswalk", "architecture/operation_crosswalk.json"),
                      ("operationalProfile", OPERATIONAL_PROFILE)]:
        if bundle[key].encode() != (ROOT / path).read_bytes():
            raise ValueError("installed operation registry mismatch")
    for row in resources:
        name = row["name"]
        raw = (ROOT / "schemas" / name).read_bytes()
        if row["source"].encode("utf-8") != raw or not matches(raw, row["digest"]):
            raise ValueError(f"installed schema bytes differ for {name}")
    return Catalog(bundle)


def check_reply_reader(path):
    """Additional consumer check with jsonschema installed. Authenticate from the checkout first."""
    raw = path.read_bytes()
    check_schema_bundle(strict_json(raw))
    pin = hashlib.sha256(raw).hexdigest()
    reader = Reader(raw, pin)
    sample = ROOT / "website/public/watch/evidence-read"
    reply = strict_json((sample / "open-tight.json").read_bytes())
    refused = strict_json((sample / "h1-exhausted.json").read_bytes())
    if not reader.verify(reply) or reader.verify(refused):
        raise ValueError("expected a payload and a refusal without a payload")
    fractional = strict_json((sample / "open-tight.json").read_bytes())
    fractional["budgets"]["requested"]["tokens"] = strict_json(b"1.00000000000000001")
    for bad in (fractional, dict(reply, operationId=reply["operationId"] + "\n"),
                dict(reply, contractBasis=dict(reply["contractBasis"], producerReleaseId="fss:release:v9")),
                dict(reply, payloadSchema="fss.agent_session.v1"),
                dict(reply, payload={"schema": reply["payloadSchema"]}),
                dict(refused, payloadSchema="fss.unknown.v1")):
        try:
            reader.verify(bad)
        except Rejected:
            continue
        raise ValueError("altered reply passed offline verification")
    print(f"verified payload, refusal and six mutations against {pin}")


def check_installed(directory):
    """Run installed programs with only the tested directory available for command lookup."""
    directory = directory.resolve(strict=True)
    names = companion_names()
    expected = {n + SUFFIX for n in ["fss", "fss-mcp", "fss-daemon", *names]}
    if {p.name for p in directory.iterdir()} != expected:
        raise ValueError("incomplete or unexpected installed command set")
    main = directory / ("fss" + SUFFIX)
    programs = [main, directory / ("fss-mcp" + SUFFIX), directory / ("fss-daemon" + SUFFIX)]
    pins = {p: fingerprint(p) for p in programs}
    if len({pin[:2] for pin in pins.values()}) != len(programs):
        raise ValueError("expected three distinct executable files")
    with tempfile.TemporaryDirectory() as work:
        env = {"PATH": str(directory), "HOME": work, "TMPDIR": work, "LANG": "C"}
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]

        def probe(command, context, *args):
            if command.parent != directory or command.name not in expected or fingerprint(command) != pins[main]:
                raise ValueError("probe must use the original installed multicall executable")
            result = subprocess.run(  # ubs:ignore — installed executable pinned above, fixed argv, no shell
                [command, *args], cwd=work, env=context, timeout=20, check=True,
                stdin=subprocess.DEVNULL, capture_output=True,
            )
            if fingerprint(command) != pins[main]:
                raise ValueError("installed command changed during probe")
            return result

        seen_help = set()
        for name in names:
            companion = directory / (name + SUFFIX)
            if companion.is_symlink() or not main.samefile(companion):
                raise ValueError(f"unexpected companion file: {name}")
            outputs = []
            for command, context in [(companion, env), (main, {**env, "FSS_MULTICALL_ARGV0": name})]:
                result = probe(command, context, "--help")
                outputs.append((result.stdout, result.stderr))
            token = rb"(?<![a-z0-9-])" + re.escape(name.encode()) + rb"(?![a-z0-9-])"
            if (outputs[0] != outputs[1] or outputs[0] in seen_help
                    or not re.search(token, b"\n".join(outputs[0]))):
                raise ValueError(f"help mismatch: {name}")
            seen_help.add(outputs[0])
            print(f"{name} --help OK", flush=True)

        def export(*args):
            result = probe(main, env, "capabilities", *args)
            if result.stderr:
                raise ValueError("unexpected schema export diagnostic")
            return result.stdout

        raw = export("--json", "--schema-bundle")
        if raw != export("--schema-bundle", "--json"):
            raise ValueError("inconsistent installed schema exports")
        catalog = check_schema_bundle(strict_json(raw))
        print(f"{len(catalog.docs)} schemas, {len(catalog.edges)} references, "
              f"{len(catalog.bases)} contract bases, bundle sha256 {hashlib.sha256(raw).hexdigest()}")
        # Exercise the installed parsers and commands with the same restricted
        # lookup path as the alias checks. These suites use only the standard
        # library, authored scene bytes and a local, unserved loopback listener.
        subprocess.run([
            sys.executable, "-B", "-S", "-m", "unittest",
            "tests.test_rc_t90_mesh_compile.InstalledMesh", "tests.test_rc_t174_world_forecast",
            "tests.test_rc_t175_shared_edge", "tests.test_rc_t177_site_diagnostics",
        ], cwd=ROOT, env={**env, "FSS_BIN": str(main)}, stdin=subprocess.DEVNULL,
            timeout=300, check=True)
        if pins != {p: fingerprint(p) for p in programs}:
            raise ValueError("installed programs changed during contract checks")


if __name__ == "__main__":
    if sys.argv[1:] == ["--cargo"]:
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "bin"
            install(dest, [], sys.stdin)
            check_installed(dest)
    elif len(sys.argv) == 3 and sys.argv[1] == "--installed":
        check_installed(Path(sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--reader":
        check_reply_reader(Path(sys.argv[2]))
    else:
        unittest.main()
