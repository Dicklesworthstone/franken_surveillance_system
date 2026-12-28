#!/usr/bin/env python3
"""Check full agent replies or a compact orientation quote against a pinned fss export offline.

Copy this file alone. Only reply validation needs jsonschema and referencing.
Use --compact for one stateless AOP-003 quote. With --hydrated, check its exact paid reply.
Authority, current rights and evidence provenance need separate proof.
"""
import argparse
import base64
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
COMPACT = "agent_response_compact_envelope.v1.json"
WIRE_STOP = "ERR-AGENT-COMPACT-WIRE-OVER-BUDGET-001"
# Frozen fss/1 stateless orientation views, in context tokens.
VIEWS = {"AVIEW-001": (120, 300), "AVIEW-002": (800, 1600), "AVIEW-008": (1500, 3000)}
# AOP-003 uses reference-v4. Keep the three original bases independently
# readable. A new media bundle carries all three additional bases together.
ORIENT_BASIS = "sha256:0b7348151f7ce4ba48a08df561920f090060978d2fba00a9e41c23afc872dd5b"
BASES = {ORIENT_BASIS,
         "sha256:a9a5a9adc804d6eba70fb2e65321c4dd074b229fdde86cb4725625d0d2ae17fa",
         "sha256:d7baa77c92610dcc4c659a7d46c6cf1cb14842568c17a94d4b42b9c0bb70d91f"}
MEDIA = {
    "fss.agent_hydration_h2.v1": ("sha256:7323c763dcbe321c1a76d2a1496d7e518300390c4cfb83a3427b7fe8deb43df7", "H2"),
    "fss.agent_hydration_h2.v2": ("sha256:6eb8afa0b242c0fabf2457fe60b9070665c5a14f88f3dbb5a26b0cba4e4a7a6c", "H2"),
    "fss.agent_hydration_h3.v1": ("sha256:af2001f486bf403ee8b15c9287120a83ff8fe62d76b080eecdbe2cf264a497da", "H3"),
}
MEDIA_PAYLOAD = "agent_media_hydration_payload.v1.json"
MEDIA_FILES = {
    "agent_media_hydration_request.v1.json": "sha256:6be6c1a541de078701aebcc44487525f61f45227f37247f5e32b9c65a0f4f07d",
    MEDIA_PAYLOAD: "sha256:a5f14129a72cf9549b01f29ed0bab8c7361965ab4a5b8ab92c5ae03cdcb412c7",
}
OPERATIONS = {name: f"AOP-{index:03}" for index, name in enumerate((
    "session.open", "session.resume", "session.orient", "session.follow", "query",
    "investigate", "plan", "commit", "wait", "cancel", "explain", "handoff", "feedback", "doctor",
), 1)}
CLASSES = dict(robust="robust_across_envelope", conditional="conditional_on_named_worlds",
               probe="information_gathering", wait="wait_and_watch",
               blocked="blocked", unavailable="unavailable")
DIALECT = "https://json-schema.org/draft/2020-12/schema"
MIB = 1024 * 1024


class Rejected(ValueError):
    """Only static messages may cross the command boundary."""


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


class WireDecimal(Decimal):
    """Preserve exponent and trailing zero spelling in native payload hashes."""

    def __new__(cls, token):
        value = super().__new__(cls, token)
        value.token = token
        return value


def strict_json(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    def finite(token):
        require(math.isfinite(float(token)), "non-finite number")
        # A fractional token count must never round into an integer. Keep
        # integer tokens distinct from decimals, as the native reader does.
        return WireDecimal(token)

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
        require(isinstance(self.bases, list) and len(self.bases) in (3, 6)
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
        media_files = self.docs.keys() & MEDIA_FILES.keys()
        if media_files or len(self.bases) != 3:
            require(len(self.bases) == 6 and media_files == MEDIA_FILES.keys(),
                    "incomplete media catalog")
            for row in rows:
                if row["name"] in MEDIA_FILES:
                    require(row["digest"] == MEDIA_FILES[row["name"]], "media schema drift")
            require(not self.tags.keys() & MEDIA.keys(), "ambiguous media schema")
            self.tags.update(dict.fromkeys(MEDIA, MEDIA_PAYLOAD))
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


def basis_digest(basis):
    """Reproduce ContractBasis::encode_canonical independently of the sender."""
    def text(value):
        data = value.encode("utf-8")
        return len(data).to_bytes(8, "big") + data

    def digest(field):
        value = basis[field]
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", value), "invalid basis digest")
        return b"\x01" + bytes.fromhex(value[7:])

    nightly = basis["acceptedNightly"]
    payload = (text("fss.canonical.v1") + text(basis["schema"]) + text(basis["semanticProtocol"])
               + digest("schemaCatalogDigest") + text(basis["ontologyGenerationId"])
               + b"".join(digest(prefix + "RegistryDigest")
                          for prefix in ("operation", "view", "capability", "error", "cost"))
               + text(basis["producerReleaseId"])
               + (b"\x00" if nightly is None else b"\x01" + text(nightly)))
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def native_bytes(raw):
    """Only a single transport line ending is outside the quoted native bytes."""
    return raw[:-2] if raw.endswith(b"\r\n") else raw.removesuffix(b"\n")


def check_projection(doc, pulse):
    receipt = doc["compressionReceipt"]
    view = doc["view" if pulse else "effectiveViewId"]
    data = doc if pulse else doc["payload"]
    require(view in VIEWS and pulse == (view == "AVIEW-001")
            and doc["op" if pulse else "operationId"] == "AOP-003"
            and doc.get("sessionId") is None and doc.get("workspaceRevision") is None,
            "expected a stateless orientation")
    refused = doc["outcome"] == "refused"
    require(doc["outcome"] in ("ok", "refused")
            and refused == (receipt["stop" if pulse else "stopReason"] == WIRE_STOP)
            and (not refused or doc["completeness"] == "bounded"), "inconsistent wire outcome")
    for key in ("protectedWorlds", "coverageGaps", "obligations", "warnings", "contradictions"):
        count = key if pulse else "preserved" + key[0].upper() + key[1:]
        require(receipt[count] == len((doc if key == "warnings" else data)[key]),
                "inconsistent compression counts")
    require(doc["contradictions"] == data["contradictions"], "inconsistent contradictions")
    if refused:
        require(data["affordances"] == [] or (pulse and data["affordances"] == ["orient.full_reply"]),
                "wire refusal offered an action")
        require(not data.get("salientEvents"), "wire refusal supplied events")
    if not pulse:
        require(len(data["affordances"]) <= 8 and len(data["salientEvents"]) <= 6
                and all(a["op"] in OPERATIONS and a["class"] in CLASSES for a in data["affordances"]),
                "unknown action or excess items")
    if data["absenceCertified" if pulse else "absenceClaimsCertified"]:
        require(data["coverageStatus"] == "complete_for_declared_domain" and not data["coverageGaps"],
                "inconsistent coverage")
    offer = doc["hydration"] if pulse else doc["hydrationHandles"]["fullCapsule"]
    require(type(offer["v"]) is int, "invalid quote version")
    if "status" in offer:
        require(offer["operation"] == "session.orient", "unknown resnapshot operation")
        return None
    size = offer["fullBytes"]
    require(size == receipt["fullBytes" if pulse else "fullEnvelopeBytes"]
            and 1 <= size <= 4 * MIB and offer["estimatedTokens"] == (size + 3) // 4
            and offer["requires"] in ("--root --principal --hydrate-compact --max-hydration-bytes",
                                      "--hydrate-compact --max-hydration-bytes")
            and offer.get("budgetTokens", 1) <= VIEWS[view][1]
            and (pulse or offer["answer"] == doc["fullResponseDigest"]), "invalid quote")
    return offer


def check_gaps(short, full, pulse, status):
    if short == full:
        return
    if status == "uncertified" and full == ["No CoverageWitness is retained for the site."]:
        require(short == ["no_coverage_witness_retained"], "changed coverage")
        return
    require(pulse and status == "not_observable" and len(short) == len(full) == 1, "missing coverage")
    label, _, sample = full[0].rpartition(" daemon sample at commit ")
    evidence = sample.rpartition(". Current activity unknown. Evidence ")[2]
    require(label and re.fullmatch(r"sha256:[0-9a-f]{64}\.", evidence)
            and short[0] == f"{label} not_observable. Current activity unknown. {evidence[:-1]}",
            "changed gap witness")


def check_recovery(doc, offer, full, pulse):
    """Compare the serialized commitments and fields shared by both projections."""
    data = doc if pulse else doc["payload"]
    capsule = full["payload"]
    frame = capsule["situationFrame"]
    worlds = frame["worldEnvelope"]
    coverage = frame["coverage"]
    receipt = capsule["compressionReceipt"]
    small = doc["compressionReceipt"]
    view = full["effectiveViewId"]
    refused = doc["outcome"] == "refused"
    require(full["outcome"] == "ok" and full["operationId"] == "AOP-003"
            and full["payloadSchema"] == "fss.situation_capsule.v1"
            and full["principalId"] == capsule["principalId"] == doc["principalId"]
            and full["contractBasis"] == capsule["contractBasis"]
            and basis_digest(full["contractBasis"]) == doc["contractBasisDigest"]
            and view == doc["view" if pulse else "effectiveViewId"] == receipt["viewId"]
            and full["sessionId"] == capsule["sessionId"] and full["missionId"] == capsule["missionId"]
            and full["decisionFingerprint"] == doc["decisionFingerprint"] == capsule["decisionFingerprint"]
            and full["payloadDigest"] == doc["payloadDigest"]
            and full["epistemicState"] == doc["epistemicState"], "changed context identity")
    anchor = capsule["anchor"]
    outer = full["inputAnchor"]
    if anchor["searchGeneration"] is None and isinstance(outer["searchGeneration"], str):
        outer = dict(outer, searchGeneration=None)
    require(outer == anchor == frame["anchor"] == worlds["anchor"] == receipt["sourceAnchor"]
            and doc["anchor"] == dict(site=anchor["deploymentId"], epoch=anchor["observationEpoch"],
                                      seq=anchor["capsuleSequence"], root=anchor["authorityRoot"]),
            "changed anchor")
    target = receipt["targetTokens"]
    require(target == full["budgets"]["requested"]["tokens"]
            and (target == offer["budgetTokens"] if "budgetTokens" in offer else target in VIEWS[view])
            and receipt["outputDigest"] == small["digest" if pulse else "receiptDigest"]
            and receipt["receiptId"] == full["compressionReceiptId"], "changed receipt or budget")
    if not refused:
        require(doc["completeness"] == full["completeness"]
                and small["stop" if pulse else "stopReason"] == receipt["stopReason"]
                and small["omittedClasses"] == len(receipt["omittedClasses"]), "changed compression")
        if pulse:
            next_ids = [i["itemId"] for i in capsule["contextPack"]["items"] if i["kind"] == "next_affordance"]
            require(sorted("context:affordance:" + a for a in data["affordances"]) == sorted(next_ids),
                    "changed next actions")
        else:
            actions = [(a["affordanceId"], a["operationId"], a["robustnessClass"])
                       for a in capsule["affordances"][:8]]
            require([(a["id"], OPERATIONS[a["op"]], CLASSES[a["class"]])
                     for a in data["affordances"]] == actions, "changed recommendations")
    require(doc["contradictions"] == full["contradictions"]
            and all(w in doc["warnings"] for w in full["warnings"]), "missing safety context")
    alternatives = [row["worldId"] for row in worlds["materialAlternativeWorlds"]]
    expected = alternatives + [row["residualId"] for row in worlds["adversarialResiduals"]]
    ids = data["protectedWorlds"] if pulse else [row["id"] for row in data["protectedWorlds"]]
    require(ids == expected or (refused and not ids), "changed protected worlds")
    effects = data["indeterminate" if pulse else "indeterminateEffects"]
    require((data["obligations"] == capsule["obligations"] and effects == capsule["indeterminateEffects"])
            or (refused and not data["obligations"] and not effects), "changed operation or obligation")
    require(data["coverageStatus"] == coverage["status"]
            and data["absenceCertified" if pulse else "absenceClaimsCertified"] is coverage["absenceClaimsCertified"],
            "changed coverage status")
    if not refused or data["coverageGaps"]:
        check_gaps(data["coverageGaps"], coverage["gaps"], pulse, data["coverageStatus"])
    if not pulse:
        require(doc["missionId"] == full["missionId"] and small["receiptId"] == receipt["receiptId"]
                and data["capsuleId"] == capsule["capsuleId"] and data["revision"] == capsule["revision"]
                and all(w["protected"] for w in data["protectedWorlds"][len(alternatives):]),
                "changed capsule or residual")


def sha256(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def media_json(value):
    """Render the native sorted payload, including the sender's exact numeric tokens."""
    if isinstance(value, dict):
        return "{" + ",".join(media_json(k) + ":" + media_json(value[k]) for k in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(media_json, value)) + "]"
    if isinstance(value, Decimal):
        return getattr(value, "token", str(value))
    text = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return re.sub(r"[\x7f-\x9f\u2028\u2029]", lambda m: "\\u%04x" % ord(m[0]), text)


def media_cost(reply, size):
    body = reply["payload"]
    visual = MEDIA[reply["payloadSchema"]][1] == "H3"
    limit = MIB if visual else MIB // 4
    spent = reply["budgets"]["consumed"]
    ask = reply["budgets"]["requested"]
    left = reply["budgets"]["remaining"]
    exposure = 0 if body is None else Decimal("0.5" if visual else "0.25")
    for key in ("tokens", "bytes", "storageOperations"):
        require(ask[key] == spent[key] + left[key], "unbalanced media budget")
    for costs, privacy in ((ask, exposure), (spent, exposure), (left, 0)):
        require(costs["privacyExposure"] == privacy and all(
            not value for key, value in costs.items()
            if key not in {"tokens", "bytes", "storageOperations", "privacyExposure"}),
            "invalid media exposure or cost")
    require(0 < ask["bytes"] <= 128 * MIB + limit and 0 < ask["storageOperations"] <= 65536,
            "invalid retained read ceiling")
    if body is None:
        require(spent["tokens"] == 0 and spent["bytes"] <= 128 * MIB, "invalid refusal price")
        return
    cost = body["budget"]
    require(cost["budgetVector"] == spent and size == cost["serializedBytes"] <= limit
            and spent["bytes"] == cost["retainedReadBytes"] + size
            and cost["mediaBytesRead"] <= cost["retainedReadBytes"] <= 128 * MIB
            and cost["storageOperations"] == spent["storageOperations"]
            and spent["tokens"] == cost["payloadTokens"] == (size + 3) // 4
            and all((cost[key] > 0) == visual
                    for key in ("decodeWorkUnits", "encodeWorkUnits", "mediaBytesRead")),
            "incorrect media quote")


def media_frames(reply):
    body = reply["payload"]
    missing = False
    total = 0
    proofs = set(reply["proofPointers"])
    require(len(proofs) == len(reply["proofPointers"]), "duplicate frame proof")
    for frame in body["frames"]:
        r = frame["receipt"]
        try:
            jpeg = base64.b64decode(frame["jpegBase64"], validate=True)
        except ValueError as exc:
            raise Rejected("invalid frame bytes") from exc
        total += len(jpeg)
        require(total <= body["limits"]["maxH3Bytes"]
                and len(jpeg) == r["outputBytes"] and jpeg.startswith(b"\xff\xd8") and jpeg.endswith(b"\xff\xd9")
                and base64.b64encode(jpeg).decode("ascii") == frame["jpegBase64"]
                and sha256(jpeg) == r["outputJpegSha256"] in proofs and r["receiptDigest"] in proofs
                and frame["segmentIndex"] == r["segmentIndex"]
                and (body["target"].startswith("event:") or body["target"] == "import:" + r["sourceImportId"]),
                "inconsistent frame receipt")
        if r["privacyMaskBinding"] == "sensor_policy":
            require(r["privacyMaskPolicyDigest"] and r["privacyMaskGeneration"] is not None
                    and r["appliedRedactionTransform"] == "transform:bounding_box_redact", "invalid mask")
        else:
            missing = True
            require(r["privacyMaskBinding"] == "no_policy_declared" and r["privacyMaskPolicyDigest"] is None
                    and r["privacyMaskGeneration"] is None and r["appliedRedactionTransform"] == "none:no_policy_at_anchor",
                    "invalid missing mask")
    warning = ("At least one frame has no declared privacy mask at this anchor. "
               "Its JPEG can show the full visible scene. Check each frame receipt before sharing.")
    require(missing == (warning in reply["warnings"]) and total == body["totalOutputBytes"],
            "mask warning or image total disagrees with receipts")


def media_bindings(reply):
    """Cross-check the disclosure and the quote. No claim about current rights or source custody."""
    tag = reply["payloadSchema"]
    visual = MEDIA[tag][1] == "H3"
    native = tag == "fss.agent_hydration_h2.v2"
    body = reply["payload"]
    projection = reply["effectivePrivacyProjection"]
    anchor = reply["inputAnchor"]
    require(isinstance(anchor, dict) and type(anchor.get("privacyEpoch")) is int
            and projection["policyGenerationId"] == f'privacy-epoch:{anchor["privacyEpoch"]}'
            and reply["completeness"] == ("bounded" if body is not None else "partial")
            and reply["epistemicState"] == "unknown" and reply["taskState"] == "none"
            and not reply["resnapshotRequired"] and not reply["affordances"]
            and (not native or reply["sessionId"] is None)
            and all(reply[k] is None for k in ("outputAnchor", "taskId", "continuation", "compressionReceiptId")),
            "invalid media anchor or task")
    raw = media_json(body).encode()
    require(sha256(raw) == reply["payloadDigest"], "incorrect media payload digest")
    media_cost(reply, len(raw))
    if body is None:
        domain = "h3" if visual else "native_h2" if native else "h2"
        values = [f"fss.hydration.{domain}_receipt.v1", "refusal",
                  reply["principalId"], reply["errorId"], *reply["warnings"]]
        seal = b"".join(len(b).to_bytes(8, "big") + b for b in map(str.encode, values))
        require(len(reply["warnings"]) == 1 and sha256(seal) == reply["decisionFingerprint"]
                and anchor["deploymentId"] == "site:hydration-refusal" and anchor["capsuleSequence"] == 0
                and projection["purpose"] == "payload-free fail-closed hydration refusal", "invalid refusal identity")
        return
    site = hashlib.sha256(anchor["deploymentId"].encode()).hexdigest()[:16]
    prefix = f'anchor:{site}:{anchor["capsuleSequence"]}:'
    require(re.fullmatch(prefix + r"(none|e0|e[1-9][0-9]{0,19}):[a-f0-9]{64}", body["anchorToken"]),
            "inconsistent media position")
    proofs = reply["proofPointers"]
    receipt = body if visual else body["receipt"]
    require(receipt["receiptDigest"] == reply["decisionFingerprint"] in proofs and len(proofs) <= 4096
            and all(re.fullmatch(r"sha256:[0-9a-f]{64}", p) for p in proofs), "missing media proof")
    if visual:
        purpose = "dual-gated privacy-checked H3 visual keyframe hydration"
        allowed = ["policy-checked-jpeg-derivatives", "h3-frame-redaction-receipts"]
        redacted = ["pixels-protected-by-active-sensor-masks", "raw-retained-bitstreams"]
        media_frames(reply)
    else:
        purpose = "capability-gated H2 structured analytic hydration"
        allowed = (["privacy-verified-native-observations", "replayed-live-fusion-and-counterfactuals",
                    "current-event-and-producing-revision", "historical-score-calibration-inputs",
                    "certified-graph-neighborhood"] if native else
                   ["retained-track-trajectories-and-boxes", "retained-model-receipt-metadata",
                    "failure-domain-support-and-graph-neighborhood"])
        redacted = ["raw-media-bytes", "unredacted-frame-pixels", "operator-notes"]
        require(body["calibrated"] == receipt["calibrated"], "calibration disagreement")
    require(projection["purpose"] == purpose and projection["allowedDomains"] == allowed
            and projection["redactedDomains"] == redacted, "incorrect disclosure domains")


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
        expected = BASES
        if MEDIA_PAYLOAD in catalog.docs:
            expected = expected | {pin for pin, _ in MEDIA.values()}
        require({basis_digest(b) for b in catalog.bases} == expected, "contract basis drift")

    def verify(self, reply):
        require(self.validators[ENVELOPE].is_valid(reply), "invalid agent response envelope")
        require(reply["contractBasis"] in self.catalog.bases, "unadvertised contract basis")
        tag = reply["payloadSchema"]
        require(tag in self.catalog.tags, "unknown payload schema")
        payload = reply["payload"]
        pin = basis_digest(reply["contractBasis"])
        if tag in MEDIA or pin not in BASES:
            require(tag in MEDIA and MEDIA[tag][0] == pin
                    and reply["operationId"] == "AOP-005" and reply["effectiveViewId"] == "AVIEW-004"
                    and reply["idempotencyKey"] is None, "media selector drift")
            projection = reply["effectivePrivacyProjection"]
            if payload is None:
                require(reply["outcome"] == "refused" and reply["errorId"] is not None
                        and reply["effectiveCapabilities"] == [] and reply["proofPointers"] == []
                        and projection["allowedDomains"] == []
                        and projection["redactedDomains"] == ["all-requested-hydration-data"]
                        and reply["safeRetry"] == "no" and reply["recoveryClass"] == "operator_action_required",
                        "invalid media refusal")
                media_bindings(reply)
                return False
            require(reply["effectiveCapabilities"] == [f"CAP-AGENT-HYDRATE-{MEDIA[tag][1]}-001"]
                    and reply["outcome"] == "ok" and reply["errorId"] is None
                    and reply["safeRetry"] == "yes_same_request" and reply["recoveryClass"] == "safe_read_retry",
                    "invalid media grant or recovery")
        if payload is None:
            return False
        require(isinstance(payload, dict) and payload.get("schema") == tag, "inconsistent payload schema")
        require(self.validators[self.catalog.tags[tag]].is_valid(payload), "invalid payload")
        if tag in MEDIA:
            media_bindings(reply)
        return True

    def verify_compact(self, raw, principal, maximum, hydrated=None):
        """Validate a bounded quote before authorizing any independent replay."""
        wire = native_bytes(raw)
        require(len(wire) <= 4096 and type(maximum) is int and 1 <= maximum <= 4 * MIB,
                "invalid compact or hydration byte limit")
        doc = strict_json(wire)
        require(COMPACT in self.validators and self.validators[COMPACT].is_valid(doc),
                "invalid compact orientation")
        pulse = doc["wireProfile"] == "compact_pulse"
        require(not pulse or len(wire) <= 1536, "oversized compact pulse")
        require(doc["principalId"] == principal and re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", principal),
                "unexpected principal")
        bases = [b for b in self.catalog.bases if basis_digest(b) == doc["contractBasisDigest"]]
        require(doc["contractBasisDigest"] == ORIENT_BASIS
                and len(bases) == 1 and doc.get("contractBasis", bases[0]) == bases[0],
                "unadvertised compact basis")
        offer = check_projection(doc, pulse)
        summary = dict(wireBytes=len(wire), outcome=doc["outcome"], wireProfile=doc["wireProfile"],
                       hydrated=False, resnapshotRequired=offer is None)
        if offer is None:
            require(hydrated is None, "resnapshot required")
            return summary
        require(offer["fullBytes"] <= maximum, "quote exceeds hydration grant")
        summary.update(fullBytes=offer["fullBytes"], estimatedTokens=offer["estimatedTokens"])
        if hydrated is not None:
            paid = native_bytes(hydrated)
            require(len(paid) == offer["fullBytes"]
                    and "sha256:" + hashlib.sha256(paid).hexdigest() == offer["answer"],
                    "full reply differs from quote")
            full = strict_json(paid)
            require(self.verify(full), "expected a complete reply")
            check_recovery(doc, offer, full, pulse)
            summary["hydrated"] = True
        return summary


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
    parser.add_argument("--compact", action="store_true", help="read one stateless orientation quote")
    parser.add_argument("--principal", help="expected caller of a compact orientation")
    parser.add_argument("--max-hydration-bytes", type=int, help="independent byte grant for the quote")
    parser.add_argument("--hydrated", help="saved full reply for this quote")
    parser.add_argument("replies", nargs="+", metavar="REPLY")
    args = parser.parse_args()
    try:
        require(len(args.replies) <= 256, "too many replies")
        reader = Reader(read_bounded(args.bundle, 32 * MIB), args.sha256)
        if args.compact:
            require(len(args.replies) == 1 and args.principal and args.max_hydration_bytes is not None,
                    "compact requires one quote, a principal and a hydration byte limit")
            quote = read_bounded(args.replies[0], 4098)
            summary = reader.verify_compact(quote, args.principal, args.max_hydration_bytes)
            if args.hydrated is not None:
                require(not summary["resnapshotRequired"], "resnapshot required")
                paid = read_bounded(args.hydrated, summary["fullBytes"] + 2)
                summary = reader.verify_compact(quote, args.principal, args.max_hydration_bytes, paid)
            print(json.dumps(summary))
            return 0
        require(args.principal is None and args.max_hydration_bytes is None and args.hydrated is None,
                "compact options require --compact")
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
