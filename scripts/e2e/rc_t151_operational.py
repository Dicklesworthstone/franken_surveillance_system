#!/usr/bin/env python3
"""Replay the operational rows and reply limits against an admitted local installation.

Run only a trusted operational_mcp_targets_contract test executable. The native
dispatcher runs in that process. Only the generated test sites are opened.
The child streams stay in memory. The report excludes raw requests, replies,
arguments, site paths, sensor identifiers, proposals and approval material.
"""
import argparse
import json
import os
import re
import sys
import time
from collections import Counter
from copy import deepcopy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import package_cli as package
import rust_qual_exec
import tree_admission_check
import verify_agent_reply as wire
from verify_agent_reply import Rejected, basis_digest, require, sha256, strict_json

CEILING = 4 * wire.MIB
BOUNDARIES = {"open-256-4194304", "open-4096-4194304", "open-0-4096", "open-0-4194303",
              "open-ok", "preview-ok", "commit-4096", "commit-262143", "commit-ok",
              "read-full", "read-exact", "read-short", "read-1024", "read-4194304"}
ROUTES = {"cli", "mcp", "direct", "cancel", "universal"}
CASES = dict.fromkeys(("privacy-masks", "cameras", "holds", "graph", "fusion", "after"), "AOP-005")
CASES.update(detect="AOP-006", independent="AOP-006", shared="AOP-006", preview="AOP-007",
             publish="AOP-008", protected="AOP-005")
for family in ("hold", "policy", "scrub"):
    CASES[family + "-plan"] = "AOP-007"
    CASES[family + "-commit"] = "AOP-008"


def texts(*items):
    return b"".join(len(s.encode()).to_bytes(8, "big") + s.encode() for s in items)


def digest(value):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", value), "invalid digest")
    return b"\x01" + bytes.fromhex(value[7:])


def optional(value, encode=texts):
    return b"\0" if value is None else b"\1" + encode(value)


def strings(items):
    return len(items).to_bytes(4, "big") + texts(*items)


def request_digest(req):
    """Independent encoding of the stateless and session-only requests used in this test."""
    budget = req["budget"]
    require(all(req[field] is None for field in ("missionId", "inputAnchor", "expectedWorkspaceRevision",
                                                 "deadlineNs", "continuation"))
            and all(n == 0 for k, n in budget.items() if k != "bytes")
            and req["taint"] == dict(containsUntrustedControlText=False, sources=[]), "unexpected request")
    privacy = req["requestedPrivacyProjection"]
    data = (texts("envelope-dispatch-request-v1") + wire.basis_bytes(req["contractBasis"])
            + texts(req["operationId"], req["requestId"], req["principalId"])
            + optional(req["sessionId"]) + bytes(3) + texts(req["viewId"]) + strings(req["targetUris"])
            + texts(req["payloadSchema"], wire.media_json(req["payload"]))
            + bytes(16) + budget["bytes"].to_bytes(8, "big") + bytes(4 + 7 * 8)
            + bytes(1) + strings(req["requestedCapabilities"])
            + texts(privacy["purpose"], privacy["policyGenerationId"]) + strings(privacy["allowedDomains"])
            + strings(privacy["redactedDomains"]) + optional(req["idempotencyKey"]) + bytes(1)
            + optional(req["expectedDecisionFingerprint"], digest) + texts(req["maxHydrationLevel"])
            + bytes([req["acceptCompression"]]) + bytes(5) + req["createdAtNs"].to_bytes(16, "big"))
    return sha256(data)


def check_receipt(row, req, reply, operation):
    receipt = row["receipt"]
    raw = row["response"].encode()
    basis = basis_digest(req["contractBasis"])
    signed = request_digest(req)
    preflight = reply["traceId"].startswith("trace:dispatch-refusal:")
    if preflight:
        # An admission failure can precede canonicalization. Its wire digest
        # must identify the original request, never an unrelated envelope.
        if receipt["requestDigest"] == sha256(row["request"].encode()):
            signed = receipt["requestDigest"]
        basis = basis_digest(reply["contractBasis"])
        require(reply["traceId"] == "trace:dispatch-refusal:" + signed, "refusal request mismatch")
    require(receipt["receiptKind"] == "fss.envelope_dispatch_receipt"
            and receipt["operationId"] == req["operationId"] == reply["operationId"]
            and receipt["operationName"] == operation and receipt["requestId"] == req["requestId"]
            and receipt["requestPayloadSchema"] == req["payloadSchema"]
            and receipt["responseSchema"] == reply["schema"]
            and receipt["responsePayloadSchema"] == reply["payloadSchema"]
            and receipt["outcome"] == reply["outcome"] and receipt["errorId"] == reply["errorId"]
            and receipt["responseDigest"] == sha256(raw) and receipt["requestDigest"] == signed
            and receipt["contractBasisDigest"] == basis and receipt["tainted"] is False
            and receipt["grantsEffectAuthority"] is False, "dispatch receipt drift")
    encoded = (texts("envelope-dispatch-receipt-v1", req["operationId"], operation, req["requestId"],
                     req["payloadSchema"], reply["schema"], reply["payloadSchema"], reply["outcome"],
                     reply["errorId"] or "<none>") + digest(basis) + digest(signed) + digest(sha256(raw)) + bytes(2))
    require(receipt["receiptDigest"] == sha256(encoded), "dispatch receipt digest drift")
    require(0 < row["limit"] <= min(req["budget"]["bytes"] or CEILING, CEILING)
            and row["sent"] == (len(raw) if len(raw) <= row["limit"] else 0), "incorrect outbound bytes")
    return signed


def expect_rejection(reader, altered):
    require(reader.validators[wire.ENVELOPE].is_valid(altered), "mutation failed outer validation")
    try:
        reader.verify(altered)
    except Rejected:
        return
    raise Rejected("accepted an inconsistent inner reply")


def mutations(reader, reply):
    """Change one decision field, preserving a valid outer envelope."""
    bad = []
    basis = basis_digest(reply["contractBasis"])
    if basis == wire.OPS_PIN:
        for other in reader.catalog.bases:
            if basis_digest(other) != basis:
                bad.append(dict(reply, contractBasis=other))
        bad.append(dict(reply, recoveryClass="resume_from_continuation"))
        if reply["outcome"] == "ok":
            bad.append(dict(reply, effectiveCapabilities=[]))
            bad.append(dict(reply, proofPointers=[]))
            bad.append(dict(reply, safeRetry=("no" if reply["safeRetry"] != "no" else "yes_same_request")))
            bad.append(dict(reply, payloadSchema="fss.agent_cognitive_envelope.v1"))
            for meter in ("bytes", "tokens"):
                changed = deepcopy(reply)
                changed["budgets"]["consumed"][meter] += 1
                bad.append(changed)
            if reply["operationId"] == "AOP-005":
                tag = "fss.agent_ops_holds.v1"
                if reply["payloadSchema"] == tag:
                    tag = "fss.agent_ops_cameras.v1"
                bad.append(dict(reply, payloadSchema=tag))
            if reply["operationId"] == "AOP-007" and reply["payload"]["intent"] == "privacy-mask":
                changed = deepcopy(reply)
                changed["payload"].update(status="retained", authorityChanged=True)
                # Resize and reprice so only the selected intent phase is wrong.
                body = wire.media_json(changed["payload"]).encode()
                changed["payloadDigest"] = sha256(body)
                price = changed["budgets"]
                price["consumed"].update(bytes=len(body), tokens=(len(body) + 3) // 4)
                for k in ("bytes", "tokens"):
                    price["remaining"][k] = price["requested"][k] - price["consumed"][k]
                require(reader.validators[wire.OPS_PAYLOAD].is_valid(changed["payload"]),
                        "altered intent must still match the union")
                bad.append(changed)
        else:
            bad.append(dict(reply, effectiveCapabilities=["CAP-AGENT-QUERY-001"]))
    elif reply["traceId"].startswith("trace:dispatch-"):
        changed = deepcopy(reply)
        changed["executionBoundary"]["notStarted"] = ([] if reply["executionBoundary"]["notStarted"]
                                                       else [reader.catalog.operations[reply["operationId"]]["name"]])
        bad.append(changed)
        bad.append(dict(reply, decisionFingerprint=sha256(b"unrelated decision")))
        if reply["proofPointers"]:
            bad.append(dict(reply, safeRetry="yes_after_refresh"))
            changed = deepcopy(reply)
            changed["proofPointers"][2] = sha256(b"unrelated reply")
            bad.append(changed)
    for changed in bad:
        expect_rejection(reader, changed)
    return len(bad)


def check_boundary(rows, replies, sites):
    require(sites.keys() == BOUNDARIES, "incomplete site evidence")
    full = rows["read-full", "boundary"]["response"].encode()
    require(full == rows["read-exact", "boundary"]["response"].encode(), "exact bound changed owner response")
    for case, site in sites.items():
        before, after = site["before"], site["after"]
        names = {"files", "fingerprint", "sessions", "sequence", "maskedPixels"}
        for snap in (before, after):
            require(snap.keys() == names and snap["files"] > 0 and digest(snap["fingerprint"])
                    and all(type(snap[k]) is int and snap[k] >= 0 for k in names - {"fingerprint"}),
                    "invalid cold read")
        row = rows[case, "boundary"]
        reply = replies[case, "boundary"]
        boundary = reply["executionBoundary"]
        expected = None
        limit = CEILING
        if case == "open-ok":
            require(before["sessions"] == 0 and after["sessions"] == 1
                    and before["sequence"] == after["sequence"] and row["sent"] > 4096, "open was not durable")
        elif case == "commit-ok":
            limit = 262144
            require(before["maskedPixels"] == 0 and after["maskedPixels"] == 64
                    and before["sequence"] + 1 == after["sequence"] and row["sent"] > 4096
                    and reply["idempotencyKey"] == replies["preview-ok", "boundary"]["idempotencyKey"],
                    "mask did not commit exactly once")
        else:
            require(before == after, "unexpected site change")
        if case.startswith("read-"):
            limit = {"read-exact": len(full), "read-short": len(full) - 1, "read-1024": 1024}.get(case, CEILING)
            if case not in ("read-exact", "read-full"):
                expected = ("ERR-AGENT-SESSION-STALE-001" if case == "read-4194304"
                            else "ERR-BUDGET-EXHAUSTED-001")
                require(boundary["completed"] == ["native_dispatch"] and reply["safeRetry"] == "no"
                        and reply["proofPointers"] == [wire.OPS_PIN, row["receipt"]["requestDigest"],
                                                        sha256(full), f"bytes:{len(full)}", f"limit:{limit}"],
                        "withheld reply lost its original evidence")
        elif case.startswith(("commit-", "open-")) and not case.endswith("-ok"):
            expected = "ERR-BUDGET-EXHAUSTED-001"
            limit = min(n for n in map(int, case.split("-")[1:]) if n)
            require(boundary["notStarted"] == [row["receipt"]["operationName"]]
                    and not boundary["completed"], "misrepresented preflight refusal")
        require(row["limit"] == limit and reply["errorId"] == expected
                and reply["outcome"] == ("ok" if expected is None else "refused"), "wrong boundary result")


def selected_row(reader, op, request, args, inputs):
    """Reconstruct the expected branch from the request before inspecting any answers."""
    profile = reader.catalog.operational
    [operation] = [row for row in profile["operations"] if row["id"] == op]
    key = operation["selector"]
    branch = operation["targets"][inputs[key]]
    grants = operation["requiredCapabilities"] + branch["additional"]
    schema = reader.validators["agent_operational_request.v1.json"]
    expected = schema.evolve(schema={"$ref": schema.schema["$id"] + "#/$defs/" + op})
    require(request["operationId"] == op and request["payloadSchema"] == profile["requestPayloadSchema"]
            and request["requestedCapabilities"] == grants
            and expected.is_valid(inputs) and expected.is_valid(request["payload"])
            and args[:3] == [reader.catalog.operations[op]["name"], "--json", "--root"]
            and args[4:6] == ["--principal", request["principalId"]], "unexpected request branch")
    options = [arg for arg in args[6:] if not arg.startswith("--capability=")]
    required = []
    for name, value in inputs.items():
        flag = name.replace("_", "-")
        if name == "resolution":
            value = "x".join(map(str, value))
        if name == "rectangles":
            [box] = value
            flag, value = "rect", ",".join(map(str, box))
        required.append(f"--{flag}=" + (value if isinstance(value, str) else wire.media_json(value)))
    require(sorted(options) == sorted(required), "CLI arguments differ from MCP input")
    return branch


def check_effects(case, inputs, payload):
    if "intent" in inputs:
        require(payload["intent"] == inputs["intent"] and
                ("approval_digest" not in inputs or payload["approvalDigest"] == inputs["approval_digest"]),
                "changed intent or approval")
    elif case in ("independent", "shared"):
        outcome = "corroborated" if case == "independent" else "shared_failure_domain_held"
        require([d["outcome"] for d in payload["decisions"]] == [outcome], "wrong corroboration")
    elif case == "detect":
        require(payload["importId"] == inputs["import_id"] and payload["framesEvaluated"] == 2,
                "probe did not inspect both frames")
    elif case == "fusion":
        require(payload["baseline"]["decision"]["kind"] == "alert", "wrong fusion result")
    elif case in ("privacy-masks", "after"):
        masked = sum(m["coverageImpact"].get("maskedPixels", 0) for m in payload["masks"])
        require(masked == (64 if case == "after" else 0), "wrong mask coverage")
    elif case in ("holds", "protected"):
        require(payload["activeHoldCount"] == int(case == "protected"), "wrong hold count")
    if "effectsAuthorized" in payload:
        require(payload["effectsAuthorized"] is False, "read granted effect authority")


def check_surfaces(reader, rows, replies):
    for case, op in CASES.items():
        for granted in (True, False):
            label = case if granted else case + "-denied"
            cli = replies[label, "cli"]
            direct = replies[label, "direct"]
            universal = replies[label, "universal"]
            require(cli == replies[label, "mcp"] and (not granted or cli == universal), "transport mismatch")
            if granted and op == "AOP-008":
                require(direct["payload"]["authorityChanged"] and not cli["payload"]["authorityChanged"]
                        and direct["payload"]["idempotencyKey"] == cli["payload"]["idempotencyKey"],
                        "unexpected repeated publication")
            else:
                require(cli == direct, "native mismatch")
            request = strict_json(rows[label, "universal"]["request"].encode())
            mcp = strict_json(rows[label, "mcp"]["request"].encode())
            args = strict_json(rows[label, "cli"]["request"].encode())
            branch = selected_row(reader, op, request, args, mcp)
            session = mcp.pop("session", None)
            require(request["payload"] == mcp and request["sessionId"] == session
                    and basis_digest(request["contractBasis"]) == wire.OPS_PIN, "request mismatch")
            granted_args = {a.split("=", 1)[1] for a in args if a.startswith("--capability=")}
            require(bool(granted_args) == granted and all(
                rows[label, via]["request"] == rows[label, "cli"]["request"] for via in ("direct", "cancel")
            ), "unexpected launch grants or native arguments")
            for via in ROUTES:
                reply = replies[label, via]
                error = None
                if via == "cancel":
                    error = "ERR-AGENT-CONTEXT-INCOMPLETE-001"
                elif not granted:
                    error = "ERR-AUTH-DENIED-001" if via == "universal" else "ERR-CAPABILITY-DENIED-001"
                if via != "universal" or granted:
                    require(reply["payloadSchema"] == branch["payload"]
                            and basis_digest(reply["contractBasis"]) == wire.OPS_PIN, "wrong response branch")
                if not error:
                    require(reply["sessionId"] == session, "session changed during dispatch")
                    check_effects(case, mcp, reply["payload"])
                require(reply["operationId"] == op and reply["errorId"] == error
                        and reply["outcome"] == ("refused" if error else "ok")
                        and (reply["payload"] is None) == bool(error)
                        and set(reply["effectiveCapabilities"]) <= granted_args, "incorrect grant, refusal or result")


def swapped_answers(reader, rows, replies):
    """Valid replies on the wrong request, including two with the very same payload schema."""
    swaps = (("privacy-masks", "graph"), ("detect", "independent"),
             ("preview", "scrub-plan"), ("publish", "scrub-commit"),
             ("independent", "shared"), ("shared", "independent"),
             ("after", "privacy-masks"), ("protected", "holds"))
    for wanted, other in swaps:
        changed = dict(replies)
        for via in ROUTES:
            changed[wanted, via] = replies[other, via]
        try:
            check_surfaces(reader, rows, changed)
        except Rejected:
            continue
        raise Rejected("comparison accepted answers for another request")
    return len(swaps)


def pending_snapshot(row):
    require(row.keys() == {"evidence", "effects", "files", "operation", "obligation"}, "invalid custody row")
    digest(row["evidence"])
    digest(row["effects"])
    names = set()
    for name, value in row["files"]:
        names.add(digest(name))
        digest(value)
    require(len(names) == len(row["files"]) > 2, "missing or duplicate path")
    return dict(evidence=row["evidence"], effects=row["effects"], count=len(names),
                tree=sha256(wire.media_json(sorted(row["files"])).encode()),
                operation=row["operation"], obligation=row["obligation"])


def check_pending(checks):
    require(len(checks) == 6, "incomplete pending-effect proof")
    first, mask, hold, policy, control, recovery = map(pending_snapshot, checks)
    require(first == mask == hold == policy, "preview or denied approval changed the deployment")
    for view in (first, control):
        require((view["operation"], view["obligation"]) == ("Committed", "Pending"),
                "missing unresolved obligation")
    require((recovery["operation"], recovery["obligation"]) == ("Indeterminate", "Indeterminate")
            and recovery["evidence"] == control["evidence"] and recovery["effects"] != control["effects"]
            and recovery["tree"] != control["tree"], "no independent reconciliation detected")
    return dict(preview=first, completedChecks=3, control=control, recovery=recovery)


def verify_outstanding(checks):
    evidence = check_pending(checks)
    for defect in ("byte", "extra", "terminal", "recovery"):
        changed = [deepcopy(row) for row in checks]
        if defect == "byte":
            value = changed[1]["files"][0][1]
            changed[1]["files"][0][1] = value[:-2] + ("01" if value.endswith("00") else "00")
        elif defect == "extra":
            changed[2]["files"].append([sha256(b"extra"), sha256(b"")])
        elif defect == "terminal":
            changed[3]["obligation"] = "Satisfied"
        else:
            changed[5] = changed[4]
        try:
            check_pending(changed)
        except Rejected:
            continue
        raise Rejected("reader missed a changed file, obligation or control")
    return dict(evidence, rejected=4)


def verify_challenges(rows, replies):
    denied = "ERR-CAPABILITY-DENIED-001"
    clock = {"clock-expired": (denied, 3), "clock-storage": ("ERR-AGENT-SESSION-STORE-INVALID-001", 1),
             "clock-moved": ("ERR-AGENT-CONTEXT-INCOMPLETE-001", 1),
             "clock-uncertain": ("ERR-CLOCK-UNCERTAIN-001", 2)}
    clocks, sessions, previews = Counter(), Counter(), Counter()
    for key, row in rows.items():
        reply = replies[key]
        error, op = reply["errorId"], reply["operationId"]
        case, via = row["case"], row["via"]
        request = strict_json(row["request"].encode())
        if error:
            require(reply["outcome"] == "refused" and reply["payload"] is None
                    and not reply["effectiveCapabilities"], "refusal disclosed an answer or an effective grant")
        if case == "preview-check":
            expected = "AOP-008" if "approval_digest" in request else "AOP-007"
            require(via == "mcp" and op == expected, "approval changed meaning")
            if not error:
                payload = reply["payload"]
                require(request["intent"] == payload["intent"]
                        and (payload["intent"] == "privacy-mask" or payload["deletionPerformed"] is False)
                        and (op != "AOP-007" or not payload["authorityChanged"]), "incorrect proposal")
            previews[request["intent"], op, error] += 1
        elif case == "session-check":
            require(error in (None, denied), "unexpected session result")
            sessions[via, op, error] += 1
        else:
            require(case in clock and via == "clock" and error == clock[case][0], "wrong final checkpoint")
            clocks[case] += 1
    require(clocks == {name: expected[1] for name, expected in clock.items()}, "missing final clock")
    expected = Counter()
    for intent, counts in (("evidence-hold", (6, 6, 4)), ("privacy-mask", (5, 2, 2)),
                           ("retention-policy", (7, 2, 6))):
        expected[intent, "AOP-007", None], expected[intent, "AOP-008", None] = counts[:2]
        expected[intent, "AOP-008", "ERR-APPROVAL-MISMATCH-001"] = counts[2]
        expected[intent, "AOP-008", "ERR-AGENT-CONTEXT-INCOMPLETE-001"] = 1
    require(previews == expected, "missing proposal, stale approval, replay or unavailable writer")
    required = Counter()
    for via, ok, rejected in (("direct", 2, 3), ("cli", 1, 1), ("mcp", 4, 6), ("universal", 1, 1)):
        required[via, "AOP-005", None], required[via, "AOP-005", denied] = ok, rejected
    required["mcp", "AOP-001", None] = required["mcp", "AOP-006", denied] = 1
    for op in ("AOP-007", "AOP-008"):
        required["mcp", op, None] = required["mcp", op, denied] = 1
    require(sessions == required, "incomplete session controls")
    return dict(quotedOrRetried=previews.total(), session=sessions.total(), finalClock=clocks.total())


def compare(reader, data, observations, outstanding):
    expected = {(name + suffix, via) for name in CASES for suffix in ("", "-denied") for via in ROUTES}
    expected.update((name, "boundary") for name in BOUNDARIES)
    challenges = [(i, row) for i, row in enumerate(data) if row["case"] in ("preview-check", "session-check")
                  or row["case"].startswith("clock-")]
    normal = [row for row in data if (row["case"], row["via"]) in expected]
    rows = {(row["case"], row["via"]): row for row in normal}
    sites = {s["case"]: s for s in observations}
    require(len(data) == len(rows) + len(challenges) and rows.keys() == expected and len(sites) == len(observations),
            "missing or repeated response")
    extra = {(row["case"] + "/" + str(i), row["via"]): row for i, row in challenges}
    rows.update(extra)
    replies, results = {}, []
    checked = 0
    for pair, row in rows.items():
        raw = row["response"].encode()
        reply = replies[pair] = strict_json(raw)
        success = reply["outcome"] == "ok"
        require(reader.verify(reply) == success, "payload disposition mismatch")
        require(reader.verify(strict_json(wire.media_json(reply).encode())) == success, "key-order dependence")
        checked += mutations(reader, reply)
        case, via = pair
        req = row["request"].encode()
        require(row["elapsedNs"] > 0 and row["exit"] == (0 if success else (1 if via == "mcp" else 5)),
                "invalid duration or result code")
        basis = basis_digest(reply["contractBasis"])
        details = dict(case=case, via=via, elapsedNs=row["elapsedNs"], exit=row["exit"],
                       input=sha256(req), inputBytes=len(req), output=sha256(raw), localBytes=len(raw),
                       sent=row["sent"], result=reply["outcome"], error=reply["errorId"],
                       operation=reply["operationId"], payloadSchema=reply["payloadSchema"],
                       profile=basis, retry=reply["safeRetry"], grants=reply["effectiveCapabilities"],
                       chargedBytes=reply["budgets"]["consumed"]["bytes"],
                       chargedTokens=reply["budgets"]["consumed"]["tokens"])
        if via in ("boundary", "universal"):
            request = strict_json(req)
            op = reader.catalog.operations[reply["operationId"]]
            signed = check_receipt(row, request, reply, op["name"])
            details.update(requestDigest=signed, receipt=row["receipt"]["receiptDigest"],
                           inputProfile=basis_digest(request["contractBasis"]), ceiling=row["limit"],
                           requestedBytes=request["budget"]["bytes"])
        else:
            require(row["receipt"] is None and row["sent"] == len(raw), "invalid transport size")
        results.append(details)
    check_boundary(rows, replies, sites)
    check_surfaces(reader, rows, replies)
    return dict(samples=results, sites=observations, rejected=checked,
                custody=verify_outstanding(outstanding), checks=verify_challenges(extra, replies),
                sharedSwapsRejected=swapped_answers(reader, rows, replies))


def checked_run(command, root, limit):
    work = {}
    streams = rust_qual_exec._supervise(command, root, time.monotonic() + limit, work)
    require(work["reason"] == "exited" and work["childExit"] == 0 and work["groupEmpty"]
            and not work["signals"], "child failed or did not drain")
    return bytes(streams["stdout"]), bytes(streams["stderr"])


def collect(suite, installed, suite_sha):
    owners = ("harness", "fss", "fss-mcp", "fss-daemon")
    paths = [suite, *(installed / name for name in owners[1:])]
    pins = [package.fingerprint(path) for path in paths]
    digests = [package.digest(path) for path in paths]
    require(digests[0] == suite_sha and len({p[:2] for p in pins}) == 4, "foreign executable")
    admission = tree_admission_check.check_tree(ROOT, require_clean=True, verify_manifest_contents=True)
    require(admission["clean_tree"], "unclean experiment")
    package.verify_installed_binaries(installed, admission)
    env = ["/usr/bin/env", "-i", "LC_ALL=C", "HOME=/tmp", "PATH=" + str(installed)]
    raw, errors = checked_run([*env, str(paths[1]), "capabilities", "--json", "--schema-bundle"], ROOT, 20)
    require(not errors, "unexpected export diagnostic")
    reader = wire.Reader(raw, sha256(raw)[7:])
    require(reader.catalog.operational, "missing operational registry")
    out, err = checked_run([*env, "FSS_OPERATIONAL_PACKAGE=" + str(installed), str(suite),
                            "--test-threads=1", "--nocapture", "evidence::", "dispatch_boundary::",
                            "preview::", "session::"],
                           ROOT / "crates/fss-cli", 180)
    require(b"test result: ok. 18 passed; 0 failed; 0 ignored;" in out, "unexpected suite coverage")
    lines = err.splitlines()
    require(all(line.startswith((b"FSS_BUILD ", b"FSS_OPS ", b"FSS_SITE ", b"FSS_PENDING ")) for line in lines),
            "unexpected harness diagnostic")

    def parse(prefix):
        return [strict_json(s[len(prefix):]) for s in lines if s.startswith(prefix)]

    [identity] = parse(b"FSS_BUILD ")
    package.check_provenance(admission, {"fss": identity})
    require(pins == [package.fingerprint(path) for path in paths]
            and digests == [package.digest(path) for path in paths], "executable changed")
    start = time.monotonic_ns()
    verified = compare(reader, parse(b"FSS_OPS "), parse(b"FSS_SITE "), parse(b"FSS_PENDING "))
    verified.update(readerNs=time.monotonic_ns() - start, bundle=sha256(raw),
                    owners=dict(zip(owners, digests, strict=True)), provenance=identity)
    package.assert_unchanged_clean_tree(ROOT, admission)
    return verified


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True, help="operational_mcp_targets_contract test binary")
    parser.add_argument("--suite-sha256", required=True, help="trusted digest of the test binary, 64 hex digits")
    parser.add_argument("--installed", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require(not args.report.exists(), "report already exists")
    report = collect(args.suite.absolute(), args.installed.resolve(strict=True), args.suite_sha256)
    data = (json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    with args.report.open("xb") as output:
        output.write(data)
    print(json.dumps(dict(sha256=sha256(data), samples=len(report["samples"]), sites=len(report["sites"]),
                          rejected=report["rejected"], sharedSwapsRejected=report["sharedSwapsRejected"])))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, TypeError, LookupError, ArithmeticError, AttributeError):
        print("Operational evidence incomplete. No child transcript was exported.", file=sys.stderr)
        sys.exit(2)
