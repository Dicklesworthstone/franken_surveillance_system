#!/usr/bin/env python3
"""Rebuild the three read-only AOP-005 media profiles independently of Rust."""
from __future__ import annotations

import json
import re
from pathlib import Path

from agent_hydration_profile_checker import (
    REFERENCE, basis_fixture, canonical_digest as digest, canonical_text as text,
    closed_object, sha,
)
from capability_registry_checker import compute_canonical_capability_digest

PROFILE = "architecture/agent_media_hydration_profile.v1.json"
CAPABILITIES = "architecture/media_hydration_capabilities.v1.json"
REQUEST = "schemas/agent_media_hydration_request.v1.json"
RESPONSE = "schemas/agent_media_hydration_payload.v1.json"
SOURCE = "crates/fss-core/src/contract_basis/media_hydration.rs"
FILES = (PROFILE, CAPABILITIES, REQUEST, RESPONSE, SOURCE,
         "registries/CAPABILITIES.md", "registries/SCHEMAS.md")
# Binary pins include the unmodified view, error, cost and release identities.
# Altering a profile requires a new generation with its own reader.
FROZEN = {
    "recorded_h2": "sha256:3120aa892d935516e170f99bdeab7a6d6f0916f76d1a38b0d35b877760df5d16",
    "native_h2": "sha256:6b86ce3e705d503faca0c3ea430f84e9567e70155463a81373a120b109d06107",
    "visual_h3": "sha256:284d7d13e0c903230be064744e7d30c775635f51578b4de055246853fcbbb269",
}
GRANTS = ["CAP-AGENT-HYDRATE-H2-001", "CAP-AGENT-HYDRATE-H3-001"]


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def freeze(catalog: str, operation: str, capability: str) -> str:
    payload = (
        text("fss/1") + digest(catalog) + text("ontology:reference:v1")
        + digest(operation) + digest(REFERENCE["view"]) + digest(capability)
        + digest(REFERENCE["error"]) + digest(REFERENCE["cost"])
        + text("fss:release:v1") + b"\x00"
    )
    return sha(basis_fixture(payload))


def branches(doc: dict, names: list[str]) -> None:
    require(doc["anyOf"] == [{"$ref": "#/$defs/" + name} for name in names],
            "media schema branches or order differ")
    for name in names:
        require(doc["$defs"][name]["additionalProperties"] is False, f"open branch {name}")


def rust_pin(source: str, key: str, expected: str) -> None:
    matches = re.findall(rf'pub const {key}: &str =\s*"([^"]+)";', source)
    require(matches == [expected], f"Rust {key} differs")


def check(root: Path) -> list[dict[str, str]]:
    """Return the independently verified fields that differ from the v4 basis."""
    raw = {path: (root / path).read_bytes() for path in FILES}
    profile, caps, request, response = (
        json.loads(raw[path], object_pairs_hook=closed_object)
        for path in (PROFILE, CAPABILITIES, REQUEST, RESPONSE)
    )
    source = raw[SOURCE].decode()
    require([profile["capabilityRegistry"], profile["requestDocument"], profile["responseDocument"]]
            == [CAPABILITIES, REQUEST, RESPONSE], "media registry paths changed")
    require(set(caps) == {"schema", "generation", "semanticProtocol", "asOf",
                          "capabilities", "tombstones", "registryDigest"},
            "unexpected capability metadata")
    capability = compute_canonical_capability_digest(caps)
    require(capability == caps["registryDigest"] == profile["capabilityRegistryDigest"],
            "capability scope or identity changed")
    require([row["id"] for row in caps["capabilities"]] == GRANTS and not caps["tombstones"],
            "unexpected media grants")
    mirror = re.findall(r"^\| (H[23]) \| [\x60](CAP-[A-Z0-9-]+)[\x60] \|",
                        raw["registries/CAPABILITIES.md"].decode(), re.M)
    require(mirror == list(zip(("H2", "H3"), GRANTS)), "capability catalog drift")
    rust_pin(source, "CAPABILITY_DIGEST", capability)
    catalog = sha(
        text("fss.agent_media_hydration_catalog.v1") + digest(REFERENCE["schema"])
        + b"".join(text(path) + digest(sha(raw[path])) for path in (REQUEST, RESPONSE))
    )
    rust_pin(source, "SCHEMA_DIGEST", catalog)
    declarations = raw["registries/SCHEMAS.md"].decode().splitlines()
    for path, doc in ((REQUEST, request), (RESPONSE, response)):
        branch_digest = sha(json.dumps(doc, ensure_ascii=False, separators=(",", ":"),
                                       sort_keys=True).encode())
        require(sum(path in line and branch_digest in line for line in declarations) == 1,
                f"missing schema catalog entry for {path}")

    routes = profile["routes"]
    require([row["name"] for row in routes] == list(FROZEN), "media route order differs")
    branches(request, list(FROZEN))
    visible = {key for name in FROZEN for key in request["$defs"][name]["properties"]}
    require(request["additionalProperties"] is False and set(request["properties"]) == visible,
            "published request fields differ from the closed route union")
    branches(response, [row["payload"] for row in routes])
    require(re.findall(r'"(AOP-005\|[^"]+)"', source) == [r["canonicalRow"] for r in routes],
            "Rust media operation rows drifted")
    fields = []
    for row in routes:
        name, payload, level = row["name"], row["payload"], row["level"]
        require(row["capability"] == GRANTS[int(level == "H3")]
                and row["launcherVisualConsent"] is (level == "H3")
                and row["nativeEvent"] is (name == "native_h2"), f"{name} grant mismatch")
        require(request["$defs"][name]["properties"]["level"] == {"const": level}
                and response["$defs"][payload]["properties"]["schema"] == {"const": payload},
                f"{name} schema mismatch")
        operation = sha(text(profile["schema"]) + digest(REFERENCE["operation"])
                        + digest(sha(raw[PROFILE])) + text(name))
        require(freeze(catalog, operation, capability) == FROZEN[name],
                f"{name} basis differs from original byte pin")
        variant = "".join(s.capitalize() for s in name.split("_"))
        matches = re.findall(rf'Self::{variant} =>\s*\{{?\s*"(sha256:[0-9a-f]{{64}})"', source)
        require(matches == [operation], f"Rust {name} operation digest differs")
        fields.append(dict(schemaCatalogDigest=catalog, operationRegistryDigest=operation,
                           capabilityRegistryDigest=capability))
    return fields


def validate_media_profile(root: Path) -> list[str]:
    try:
        check(root)
    except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
        return [f"[ERR-OP-REGISTRY-DRIFT-001] {PROFILE} {exc}"]
    return []
