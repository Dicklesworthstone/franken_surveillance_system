"""Independent check on the three recorded watch reports, without a recorder or FSS runtime."""
import copy
import hashlib
import json
import re
import shlex


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def check_digest(value):
    require(isinstance(value, str) and re.fullmatch("sha256:[0-9a-f]{64}", value)
            and value != "sha256:" + "0" * 64, "invalid digest")
    return value


def verify_imports(reads, inputs, expected):
    require(len(reads) == len(inputs) == len(expected) == 3 and inputs == expected, "film inputs")
    ids = [check_digest(args[args.index("--import-id") + 1]) for args in reads]
    require(len(set(ids)) == 3, "repeated film")


def compare_replay(root, reads, receipt, originals, copies, restoration=None):
    """Only anchor-derived digests and actionable commands may differ across layouts."""
    require(len(reads) == len(originals) == len(copies) == 3, "missing replay")
    a = receipt["source_v1_anchor"]
    b = receipt["dest_v2_anchor"]
    require(a["commit_sequence"] == b["commit_sequence"] == 14
            and a["site_lineage"] == b["site_lineage"] == "site:juniper-house"
            and check_digest(a["state_root"]) != check_digest(b["state_root"]), "migration anchors")
    if restoration is not None:
        fence = restoration["destination_anchor"]
        require(restoration["alert_effects_disabled"] is True
                and restoration["effect_reconciliation_performed"] is False
                and fence["deploymentId"] == b["site_lineage"]
                and fence["capsuleSequence"] == b["commit_sequence"] + 1
                and check_digest(fence["authorityRoot"]) not in (a["state_root"], b["state_root"]),
                "restore fence")
        b = dict(b, commit_sequence=fence["capsuleSequence"], state_root=fence["authorityRoot"])
    rows = []
    for i, args in enumerate(reads):
        left, right = copy.deepcopy((originals[i], copies[i]))
        require("publication_refusal_id" not in left and
                right.pop("publication_refusal_id") == "ERR-INGEST-RECORDED-LAYOUT-001", "publication")
        expected = 3, 20, 5
        published = int(i != 1)
        require(left.pop("authority_sequence") == a["commit_sequence"]
                and right.pop("authority_sequence") == b["commit_sequence"], "current sequence")
        require(left["format"] == "fss.recorded_watch_report.v1"
                and left["import_identity"] == args[args.index("--import-id") + 1]
                and left["frames_decoded"] == (64, 48, 64)[i]
                and left["already_published_count"] == published and left["published_count"] == 0
                and left["candidate_count"] == len(left["candidates"]) == expected[i]
                and left["prepared_count"] == expected[i] - published, "unexpected watch")
        for field in ("effects_authorized", "alert_authorized", "absence_certifiable", "corroborated"):
            require(left[field] is False, field)
        prefix = ["fss-event", "watch", "--root", str(root), *args]

        def command(pair, field, expected):
            src, dst = pair
            require(dst.pop(field) is None, "unavailable V2 command")
            value = src.pop(field)
            if expected:
                require(isinstance(value, str) and shlex.split(value) == prefix + expected, "V1 command")
            else:
                require(value is None, "redundant command")

        candidates = left["candidates"]
        require(len({item["candidate_id"] for item in candidates}) == len(candidates)
                and sum(item["status"] == "already_published" for item in candidates) == published,
                "candidate identities")
        for old, new in zip(candidates, right["candidates"], strict=True):
            require(old["status"] in ("prepared", "already_published"), "event state")
            approval = ["--approve", check_digest(old["proposal_digest"])] if old["status"] == "prepared" else []
            command((old, new), "publish_command", approval)
        changed = []

        def anchor_digest(pair, field):
            x, y = (check_digest(obj.pop(field)) for obj in pair)
            require(x != y, "unrebound " + field)
            changed.append([x, y])

        coverage = left["coverage"], right["coverage"]
        require(coverage[0]["coverage_status"] == ("already_retained" if i == 1 else "proposed"), "coverage")
        approval = ["--retain-coverage", coverage[0]["approval_digest"]] if i != 1 else []
        command(coverage, "retain_command", approval)
        anchor_digest(coverage, "approval_digest")
        (old,), (new,) = [doc["records"] for doc in coverage]
        require(old.pop("basis_commit") == a["commit_sequence"]
                and new.pop("basis_commit") == b["commit_sequence"], "stale basis")
        anchor_digest((old, new), "record_digest")
        (z1,), (z2,) = old["zones"], new["zones"]
        require(coverage[0]["witness_count"] == len(z1["witnesses"]) == (2, 7, 3)[i]
                and len(z1["uncovered"]) == (7, 20, 6)[i], "coverage lost")
        for first, second in zip(z1["witnesses"], z2["witnesses"], strict=True):
            witnesses = first["witness"], second["witness"]
            for witness, anchor in zip(witnesses, (a, b), strict=True):
                actual = witness["anchor"]
                require(actual["deploymentId"] == anchor["site_lineage"]
                        and actual.pop("capsuleSequence") == anchor["commit_sequence"]
                        and actual.pop("authorityRoot") == anchor["state_root"], "wrong evidence root")
            anchor_digest(witnesses, "witnessDigest")
        require(canonical(left) == canonical(right), "replay changed")
        rows.append(dict(identity=left["import_identity"], analysis=check_digest(left["analysis_digest"]),
                         candidates=len(candidates), published=published, frames=left["frames_decoded"],
                         witnesses=coverage[0]["witness_count"], uncovered=len(z1["uncovered"]),
                         rebound=changed, common="sha256:" + hashlib.sha256(canonical(left)).hexdigest()))
    return rows
