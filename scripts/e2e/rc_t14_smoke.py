"""Run and verify the RC-T14 synthetic diagnostic. No field data is admitted here."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


STEPS = {
    "rc_t14_leakage_guards_refuse_overlap_and_disagreement_folds": "leakage_and_fold_guards",
    "rc_t14_inv055_refuses_cross_generation_score_and_llr_mixing": "inv055_generation_pinning",
    "rc_t14_mondrian_per_slice_coverage_unseen_fallback_and_bocpd_freeze": "mondrian_6_slice_coverage_and_fallbacks",
    "rc_t14_off_policy_ips_dr_oracle_and_inv074_human_gate": "ips_dr_oracle_and_inv074_gate",
    "rc_t14_10000_hour_evalue_null_supermartingale_and_ttd_proof": "evalue_10000h_null_supermartingale",
    "rc_t14_milliban_sequential_eprocess_hull_clustering_and_ville_bounds": "milliban_eprocess_hull_and_ville",
    "rc_t14_fss_evaluate_cli_and_honest_corpus_status": "fss_evaluate_and_owner_corpus_check",
}
EVALUATE = "rc_t14_fss_evaluate_cli_and_honest_corpus_status"
FIXTURE = Path("fixtures/evaluation/cli-smoke")
OPTIONS = [
    "--pipeline-generation", "pipe:rc-t14:v1",
    "--model-generation", "model:rc-t14:v1",
    "--policy-generation", "policy:rc-t14:v1",
    "--max-false-alerts", "1",
    "--per-observed-ns", "3600000000000",
    "--calibration-bins", "0,300000,700000",
    "--calibration-generation", "cal:rc-t14:v1",
    "--conformal-alpha-ppm", "100000",
]


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def inputs(binary, fixture):
    return {
        "scope": "synthetic_cli_smoke",
        "executable": file_digest(binary),
        "labels": file_digest(fixture / "labels.tsv"),
        "candidates": file_digest(fixture / "candidates.tsv"),
        "options": OPTIONS,
    }


def commit(values):
    return digest(json.dumps(values, sort_keys=True, separators=(",", ":")).encode())


def decode(data):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON key")
        return obj
    value = json.loads(data, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def check_report(raw):
    doc = decode(raw)
    calibration = doc["score_calibration"]
    conformal = doc["split_conformal"]
    if not (
        doc.get("schema") == "fss.evaluation.cli.v1"
        and doc["derived_only"] is True
        and doc["threshold_activated"] is False
        and doc["coverage_basis"] == "caller_declared"
        and doc["identity"] == dict(pipeline_generation=OPTIONS[1],
                                    model_generation=OPTIONS[3], policy_generation=OPTIONS[5])
        and calibration["schema"] == "fss.score_calibration.v1"
        and (calibration["true_positives"], calibration["false_positives"]) == (1, 1)
        and [(b["lo_ppm"], b["hi_ppm"], b["true_positives"], b["false_positives"])
             for b in calibration["bins"]] == [
                 (0, 299999, 0, 0), (300000, 699999, 0, 1), (700000, 1000000, 1, 0)]
        and conformal["schema"] == "fss.fusion.split_conformal.v1"
        and conformal["generation"] == calibration["generation"] == OPTIONS[13]
        and conformal["alpha_ppm"] == int(OPTIONS[15])
        and conformal["state"] == "abstained_insufficient_calibration"
        and conformal["sample_count"] == 1 and conformal["minimum_samples_required"] == 9
        and conformal["threshold_ppm"] is None
        and conformal["threshold_activated"] is False
        and doc["policy"]["max_false_alerts"] == OPTIONS[7]
        and doc["policy"]["per_observed_ns"] == OPTIONS[9]
    ):
        raise ValueError("incorrect synthetic evaluator profile")
    # Freeze the semantic control as well as the byte hashes. One hidden
    # truth and one candidate inside the gap must stay out of the score.
    if any(type(v) is not int for v in doc["counts_full_matching"].values()) or doc["counts_full_matching"] != {
        "truth_events": 2, "observable_truth_events": 1, "not_observable_truth_events": 1,
        "candidates": 3, "candidates_inside_not_observable": 1,
        "candidates_matched_not_observable_truth": 0,
        "true_positives": 1, "false_positives": 1, "false_negatives": 0,
    } or doc["durations"] != dict(total_ns="1000", not_observable_ns="100", observed_ns="900"):
        raise ValueError("synthetic observability or scoring changed")
    return doc


def validate(rows, run_id, expected, raw):
    seen = set()
    for row in rows:
        name = row["test_name"]
        if name in seen or name not in STEPS or STEPS[name] != row["step_id"]:
            raise ValueError("duplicate or unregistered test and step pair")
        seen.add(name)
        if not (
            row["bead_id"] == "RC-T14" and row["run_id"] == run_id
            and row["correlation_id"] == f"corr-{name}-{STEPS[name]}"
            and type(row["seed"]) is int and row["seed"] == 14 and row["plane"] == "cognition"
            and row["outcome"] == "pass" and row["error_code"] == ""
            and type(row["obligations_open"]) is int and row["obligations_open"] == 0
            and all(type(row[k]) is int and row[k] >= 0 for k in ("ts_ms", "latency_ms"))
            and isinstance(row["detail"], str) and row["detail"]
            and all(re.fullmatch(r"sha256:[a-f0-9]{64}", row[k])
                    for k in ("input_digest", "output_digest"))
        ):
            raise ValueError(f"invalid record for {name}")
        if name == EVALUATE and (
            row["inputs"] != expected or row["input_digest"] != commit(expected)
            or row["output_digest"] != digest(raw)
        ):
            raise ValueError("evaluator, fixture, options or report changed")
    if seen != STEPS.keys():
        raise ValueError("missing steps: " + ", ".join(sorted(STEPS.keys() - seen)))


def evaluate(output, binary, run_id, disposition):
    expected = dict(inputs(binary, FIXTURE), owner_input=disposition)
    start = time.monotonic_ns()
    with tempfile.TemporaryDirectory(prefix="fss-rc-t14-") as tmp:
        shim = Path(tmp) / "fss-evaluate"
        shim.symlink_to(binary.resolve(strict=True))
        with (output / f"fss_evaluate_smoke_{run_id}.json").open("xb") as stream:
            subprocess.run([shim, "--labels", FIXTURE / "labels.tsv",
                            "--candidates", FIXTURE / "candidates.tsv", *OPTIONS],
                           stdout=stream, check=True, timeout=120)
    raw = read_bounded(output / f"fss_evaluate_smoke_{run_id}.json")
    check_report(raw)
    row = dict(ts_ms=time.time_ns() // 1_000_000, run_id=run_id, bead_id="RC-T14",
               test_name=EVALUATE, step_id=STEPS[EVALUATE],
               correlation_id=f"corr-{EVALUATE}-{STEPS[EVALUATE]}", plane="cognition",
               seed=14, latency_ms=(time.monotonic_ns() - start) // 1_000_000,
               obligations_open=0, inputs=expected, input_digest=commit(expected),
               output_digest=digest(raw), outcome="pass", error_code="",
               detail="Compiled evaluator scored only the synthetic CLI fixture.")
    with (output / f"rc_t14_{run_id}.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps(row) + "\n")


def read_bounded(path):
    with path.open("rb") as stream:
        data = stream.read(1_048_577)
    if not data or len(data) > 1_048_576:
        raise ValueError("empty or oversized diagnostic record")
    return data


def verify(output, binary, run_id, disposition):
    log = output / f"rc_t14_{run_id}.jsonl"
    raw = read_bounded(output / f"fss_evaluate_smoke_{run_id}.json")
    doc = check_report(raw)
    rows = [decode(line) for line in read_bounded(log).splitlines()]
    expected = dict(inputs(binary, FIXTURE), owner_input=disposition)
    validate(rows, run_id, expected, raw)
    return {
        "schema": "fss.rc_t14.synthetic_summary.v2",
        "bead_id": "RC-T14", "run_id": run_id,
        "status": "passed_statistical_and_cli_gauntlet_owner_corpus_pending",
        "owner_corpus_fss_yslqz": "corpus_unavailable",
        "owner_input": disposition, "owner_bytes_consumed": 0, "field_eligible": False,
        "inputs": expected, "output_digest": digest(raw),
        "counts_full_matching": doc["counts_full_matching"], "durations": doc["durations"],
        "split_conformal": doc["split_conformal"],
        "jsonl_records": len(rows), "jsonl_path": log.name,
        "records": [{k: row[k] for k in ("test_name", "step_id", "outcome",
                                          "input_digest", "output_digest")} for row in rows],
    }


if __name__ == "__main__":
    mode, directory, executable, run, owner = sys.argv[1:]
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}", run):
        raise SystemExit("invalid RC-T14 run identity")
    if owner not in ("not_supplied", "withheld"):
        raise SystemExit("unknown owner input disposition")
    dest, exe = Path(directory), Path(executable)
    try:
        if mode == "evaluate":
            evaluate(dest, exe, run, owner)
        elif mode == "summarize":
            summary = verify(dest, exe, run, owner)
            with (dest / f"summary_{run}.json").open("x", encoding="utf-8") as result:
                json.dump(summary, result, indent=2)
                result.write("\n")
            print(f"[rc-t14] {run}: synthetic diagnostics passed, owner evaluation pending")
        else:
            raise ValueError("unknown stage")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"RC-T14 {mode} failed: {type(exc).__name__}: {exc}") from exc
