#!/usr/bin/env python3
"""Check full agent reply schemas against a trusted, pinned fss export, entirely offline.

Copy this file alone. Only reply validation needs jsonschema and referencing.
This checks wire shape and basis membership. Authority and provenance need separate proof.
"""
import argparse
import hashlib
import json
import math
import re
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urljoin

ROOT = "https://franken-surveillance-system.invalid/schemas/"
DIRECTORIES = (ROOT, "https://franken-surveillance-system.dev/schemas/",
               "https://franken-surveillance-system.local/schemas/", "https://fss.local/schemas/",
               "https://github.com/Dicklesworthstone/franken_surveillance_system/schemas/")
ENVELOPE = "agent_response_envelope.v1.json"
DIALECT = "https://json-schema.org/draft/2020-12/schema"
MIB = 1024 * 1024


class Rejected(ValueError):
    """Only static messages may cross the command boundary."""


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


def strict_json(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    def finite(token):
        require(math.isfinite(float(token)), "non-finite number")
        # A fractional token count must never round into an integer. Keep
        # integer tokens distinct from decimals, as the native reader does.
        return Decimal(token)

    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                         parse_float=finite, parse_constant=finite)
        # Python's JSON decoder otherwise permits escaped lone surrogates.
        if b"\\u" in raw:
            json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        return obj
    except Rejected:
        raise
    except (ValueError, InvalidOperation, RecursionError) as exc:
        raise Rejected("invalid JSON") from exc


def pointer(doc, fragment):
    if fragment:
        require(fragment.startswith("/") and not re.search(r"[%#]|~(?![01])", fragment),
                "invalid pointer")
        for part in fragment[1:].split("/"):
            key = part.replace("~1", "/").replace("~0", "~")
            if isinstance(doc, list):
                require(re.fullmatch(r"0|[1-9][0-9]*", key) and int(key) < len(doc),
                        "invalid array index")
                doc = doc[int(key)]
            else:
                require(isinstance(doc, dict) and key in doc, "unresolved pointer")
                doc = doc[key]
    require(isinstance(doc, (dict, bool)), "non-schema target")
    return doc


def references(doc):
    todo = [(doc, 0)]
    while todo:
        value, depth = todo.pop()
        require(depth <= 128, "schema depth exceeded")
        if isinstance(value, list):
            todo.extend((item, depth + 1) for item in value)
        elif isinstance(value, dict):
            require(not (depth and "$id" in value)
                    and not {"$anchor", "$dynamicAnchor", "$dynamicRef", "$recursiveRef"} & value.keys(),
                    "unsupported reference scope")
            if "$ref" in value:
                ref = value["$ref"]
                require(isinstance(ref, str) and len(ref.encode()) <= 1024, "invalid reference")
                yield ref
            todo.extend((item, depth + 1) for item in value.values())


class Catalog:
    """Check every local edge once, including edges unused by the supplied replies."""

    def __init__(self, bundle):
        require(isinstance(bundle, dict)
                and set(bundle) == {"format", "registryDigest", "contractBases", "resources"}
                and bundle["format"] == "fss.offline-schema-bundle/1"
                and isinstance(bundle["registryDigest"], str)
                and re.fullmatch(r"sha256:[0-9a-f]{64}", bundle["registryDigest"]), "invalid bundle")
        self.bases = bundle["contractBases"]
        require(isinstance(self.bases, list) and len(self.bases) == 3
                and all(isinstance(b, dict) and b.get("schema") == "fss.agent_contract_basis.v1"
                        and self.bases.count(b) == 1 for b in self.bases), "invalid contract bases")
        rows = bundle["resources"]
        require(isinstance(rows, list) and 0 < len(rows) <= 512, "invalid resource count")
        self.docs = {}
        self.tags = {}
        expected = {}
        remaining = 4 * MIB
        for row in rows:
            require(isinstance(row, dict) and set(row) == {"name", "baseUri", "uris", "digest", "source"}
                    and isinstance(row["source"], str), "invalid resource")
            name = row["name"]
            require(isinstance(name, str) and len(name) <= 160 and ".." not in name
                    and re.fullmatch(r"[a-z][A-Za-z0-9._-]*\.json", name)
                    and name not in self.docs, "invalid or duplicate name")
            source = row["source"].encode("utf-8")
            remaining -= len(source)
            require(remaining >= 0, "schema byte limit exceeded")
            require(row["digest"] == "sha256:" + hashlib.sha256(source).hexdigest(), "resource mismatch")
            doc = strict_json(source)
            require(isinstance(doc, dict) and doc.get("$schema") == DIALECT, "unsupported dialect")
            base = ROOT + name if doc.get("$id") == "schemas/" + name else doc.get("$id")
            require(base == row["baseUri"] and base in [d + name for d in DIRECTORIES], "unknown base")
            doc["$id"] = base
            self.docs[name] = doc
            expected[name] = {ROOT + name, base}
            tag = doc.get("properties", {}).get("schema", {})
            if isinstance(tag, dict) and "const" in tag:
                require(isinstance(tag["const"], str) and tag["const"] not in self.tags,
                        "ambiguous payload schema")
                self.tags[tag["const"]] = name

        require(ENVELOPE in self.docs, "missing envelope")
        self.edges = []
        for name, doc in self.docs.items():
            for ref in references(doc):
                require(len(self.edges) < 16_384, "reference limit exceeded")
                leaf, _, fragment = ref.partition("#")
                target = leaf or name
                require(target in self.docs, "unregistered reference")
                expected[target].add(urljoin(doc["$id"], target))
                self.edges.append((doc["$id"], ref, pointer(self.docs[target], fragment)))
        self.bindings = {}
        for row in rows:
            name = row["name"]
            require(row["uris"] == sorted(expected[name]), "inconsistent aliases")
            for uri in row["uris"]:
                require(uri not in self.bindings, "duplicate URI")
                self.bindings[uri] = name


def exact_end_anchors(resources):
    """Python's $ also matches before a final newline. Use the registry's exact end."""
    def pattern(value):
        if value.endswith("$") and not value.endswith(r"\$"):
            return value[:-1] + r"\Z"
        return value

    # Walk actual subschemas, never annotation or const data. Only the parsed
    # validator copy is adapted. Raw bytes have already been checked.
    todo = list(resources)
    while todo:
        resource = todo.pop()
        node = resource.contents
        if isinstance(node, dict):
            if "pattern" in node:
                node["pattern"] = pattern(node["pattern"])
            if "patternProperties" in node:
                node["patternProperties"] = {pattern(k): v for k, v in node["patternProperties"].items()}
            todo.extend(resource.subresources())


class Reader:
    def __init__(self, raw, sha256):
        require(hashlib.sha256(raw).hexdigest() == sha256, "bundle pin mismatch")
        self.catalog = catalog = Catalog(strict_json(raw))
        from jsonschema import Draft202012Validator
        from referencing import Registry, Resource
        from referencing.exceptions import NoSuchResource

        def deny(uri):
            raise NoSuchResource(ref=uri)

        resources = {name: Resource.from_contents(doc) for name, doc in catalog.docs.items()}
        registry = Registry(retrieve=deny).with_resources(
            (uri, resources[name]) for uri, name in catalog.bindings.items())
        for base, ref, target in catalog.edges:
            require(registry.resolver(base).lookup(ref).contents is target, "reference disagreement")
        exact_end_anchors(resources.values())
        self.validators = {name: Draft202012Validator(doc, registry=registry)
                           for name, doc in catalog.docs.items()}
        basis = self.validators["agent_contract_basis.v1.json"]
        require(all(basis.is_valid(b) for b in catalog.bases), "invalid contract basis")

    def verify(self, reply):
        require(self.validators[ENVELOPE].is_valid(reply), "invalid agent response envelope")
        require(reply["contractBasis"] in self.catalog.bases, "unadvertised contract basis")
        tag = reply["payloadSchema"]
        require(tag in self.catalog.tags, "unknown payload schema")
        payload = reply["payload"]
        if payload is None:
            return False
        require(isinstance(payload, dict) and payload.get("schema") == tag, "inconsistent payload schema")
        require(self.validators[self.catalog.tags[tag]].is_valid(payload), "invalid payload")
        return True


def read_bounded(path, limit):
    path = Path(path)
    require(path.is_file(), "expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "input too large")
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--sha256", required=True, help="trusted SHA-256 hex digest of the exact export")
    parser.add_argument("replies", nargs="+", metavar="REPLY")
    args = parser.parse_args()
    try:
        require(len(args.replies) <= 256, "too many replies")
        reader = Reader(read_bounded(args.bundle, 32 * MIB), args.sha256)
        payloads = 0
        for path in args.replies:
            payloads += reader.verify(strict_json(read_bounded(path, 16 * MIB)))
    except Rejected as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except ImportError:
        print("requires jsonschema with Draft 2020-12 and referencing support", file=sys.stderr)
        return 2
    except Exception:
        # Validator diagnostics can include the complete input, including private evidence.
        print("input unreadable or validation failed", file=sys.stderr)
        return 1
    print(json.dumps({"bundleSha256": args.sha256, "resources": len(reader.catalog.docs),
                      "references": len(reader.catalog.edges), "envelopes": len(args.replies),
                      "payloads": payloads}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
