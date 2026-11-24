import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

const fieldMap = (lines) =>
  Object.fromEntries(
    lines
      .filter((line) => line.includes("="))
      .map((line) => {
        const at = line.indexOf("=");
        return [line.slice(0, at), line.slice(at + 1)];
      }),
  );

/**
 * Pure comparison between two native `fss-event watch` reports run over the same recording
 * under different `--detector-max-inferences` budgets. Always reports charged operations
 * (`executed_macs`) and newly evaluated segments even when the second run adds zero detections.
 */
export function diffInferenceBudgets(reportLow, reportHigh) {
  assert.equal(reportLow.format, "fss.recorded_watch_report.v1");
  assert.equal(reportHigh.format, "fss.recorded_watch_report.v1");
  assert.equal(reportLow.import_identity, reportHigh.import_identity, "Reports must share import_identity");
  assert.equal(reportLow.first_segment, reportHigh.first_segment);
  assert.equal(reportLow.segment_count, reportHigh.segment_count);

  const cLow = reportLow.detector_cascade;
  const cHigh = reportHigh.detector_cascade;
  assert.ok(cLow && cHigh, "Both reports must include detector_cascade");
  assert.equal(cLow.package_digest, cHigh.package_digest, "Reports must share detector package digest");
  assert.equal(cLow.model_id, cHigh.model_id);
  assert.ok(cHigh.max_inferences > cLow.max_inferences, "Second budget must exceed first budget");

  const summarizeRun = (report) => {
    const dc = report.detector_cascade;
    let totalMacs = 0;
    let totalDetections = 0;
    const framesBySeg = {};
    for (const f of dc.frames) {
      const macs = f.status === "inferred" ? Number(f.executed_macs) : 0;
      const dets = f.status === "inferred" ? f.detections ?? [] : [];
      if (f.status === "inferred") {
        assert.ok(Number.isSafeInteger(macs) && macs > 0, `Inferred segment ${f.segment} must report positive executed_macs`);
      }
      totalMacs += macs;
      totalDetections += dets.length;
      framesBySeg[f.segment] = {
        segment: f.segment,
        status: f.status,
        executedMacs: macs,
        detections: dets,
        inferenceIdentity: f.inference_identity ?? null,
        outputDigest: f.output_digest ?? null,
        detectionReportDigest: f.detection_report_digest ?? null,
      };
    }
    return {
      maxInferences: dc.max_inferences,
      framesPerTrack: dc.frames_per_track,
      inferenceCount: dc.inference_count,
      budgetExhausted: dc.budget_exhausted,
      cascadeDigest: dc.cascade_digest,
      analysisDigest: report.analysis_digest,
      selectedSegments: dc.selected_segments,
      inferredSegments: dc.inferred_segments,
      budgetSkippedSegments: dc.budget_skipped_segments,
      cascadeSkippedSegments: dc.cascade_skipped_segments,
      totalExecutedMacs: totalMacs,
      totalDetections,
      framesBySeg,
      eventKind: report.event_kind,
      eventState: report.event_state,
      corroborated: report.corroborated,
      alertAuthorized: report.alert_authorized,
      candidateClassEvidence: report.candidates[0]?.class_evidence ?? [],
    };
  };

  const run1 = summarizeRun(reportLow);
  const run2 = summarizeRun(reportHigh);
  const inferred1Set = new Set(run1.inferredSegments);
  const newlyEvaluatedSegments = run2.inferredSegments.filter((seg) => !inferred1Set.has(seg));
  assert.ok(newlyEvaluatedSegments.length > 0, "Larger budget must evaluate at least one new segment");

  const additionalMacs = run2.totalExecutedMacs - run1.totalExecutedMacs;
  assert.ok(additionalMacs > 0, "Larger budget must report positive additional charged operations");
  const additionalDetections = run2.totalDetections - run1.totalDetections;

  return {
    run1,
    run2,
    newlyEvaluatedSegments,
    additionalInferences: run2.inferenceCount - run1.inferenceCount,
    additionalExecutedMacs: additionalMacs,
    additionalDetections,
    addedZeroDetections: additionalDetections === 0,
  };
}

export function readInferenceBudget(directory, dropoutDirectory, intrusionDirectory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.inference_budget.v1");

  const checked = (name) => {
    const data = read(name);
    assert.equal(sha(data), manifest.files[name], `${name} digest mismatch`);
    return data;
  };

  // Pin to the published Juniper House blend and porch delivery movie.
  const sceneBytes = readFileSync(join(intrusionDirectory, "scene.json"));
  const scene = JSON.parse(sceneBytes);
  assert.equal(sha(sceneBytes), manifest.sceneSha256, "scene.json digest mismatch");
  assert.equal(manifest.model, scene.source_blend_sha256, "House blend digest mismatch");
  const movieBytes = readFileSync(join(dropoutDirectory, "complete.mkv"));
  const movieSha = sha(movieBytes);
  assert.equal(movieSha, manifest.sourceMovieSha256, "complete.mkv digest mismatch");

  const imp = fieldMap(checked("porch-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(imp.verified_source_sha256, `sha256:${movieSha}`);
  assert.equal(imp.import_identity, manifest.importIdentity);

  const report1Bytes = checked("watch-budget-1.json");
  const report2Bytes = checked("watch-budget-2.json");
  const report1 = JSON.parse(report1Bytes);
  const report2 = JSON.parse(report2Bytes);
  assert.equal(report1.import_identity, manifest.importIdentity);
  assert.equal(report2.import_identity, manifest.importIdentity);

  const diff = diffInferenceBudgets(report1, report2);
  assert.deepEqual(diff.run1.inferredSegments, manifest.inferredSegmentsByBudget["1"]);
  assert.deepEqual(diff.run2.inferredSegments, manifest.inferredSegmentsByBudget["2"]);
  assert.deepEqual(diff.newlyEvaluatedSegments, manifest.newlyEvaluatedSegments);
  assert.equal(diff.run2.eventKind, "unclassified");
  assert.equal(diff.run2.corroborated, false);
  assert.equal(diff.run2.alertAuthorized, false);

  // Verify exported native JPEG frames for all evaluated segments.
  const evaluatedFrames = {};
  for (const seg of diff.run2.inferredSegments) {
    const meta = manifest.frames[String(seg)];
    assert.ok(meta, `Missing exported frame metadata for segment ${seg}`);
    const jpgBytes = checked(meta.jpgFile);
    const expFields = fieldMap(checked(meta.exportReceipt).toString("utf8").trim().split("\n"));
    assert.equal(expFields.mjpeg_sha256, `sha256:${sha(jpgBytes)}`);
    assert.equal(Number(expFields.mjpeg_bytes), jpgBytes.length);
    assert.equal(Number(expFields.source_segment), seg);
    const fInfo = diff.run2.framesBySeg[seg];
    const topDet = fInfo.detections[0] ?? null;
    const boxPx = topDet
      ? topDet.bounds_subpixel.map((v) => v / 256)
      : null;
    const ev2 = diff.run2.candidateClassEvidence.find((e) => e.segment === seg) ?? null;
    const ev1 = diff.run1.candidateClassEvidence.find((e) => e.segment === seg) ?? null;
    evaluatedFrames[seg] = {
      segment: seg,
      seconds: seg / manifest.fps,
      jpgFile: meta.jpgFile,
      jpgBytes: jpgBytes.length,
      jpgSha256: expFields.mjpeg_sha256,
      exportReceipt: meta.exportReceipt,
      executedMacs: fInfo.executedMacs,
      inferenceIdentity: fInfo.inferenceIdentity,
      detectionReportDigest: fInfo.detectionReportDigest,
      detections: fInfo.detections,
      topBoxPx: boxPx,
      budget1Outcome: ev1?.outcome ?? (diff.run1.inferredSegments.includes(seg) ? "inferred" : "budget_exhausted"),
      budget1RefusalId: ev1?.refusal_id ?? null,
      budget2Outcome: ev2?.outcome ?? "inferred",
      budget2IouPpm: ev2?.iou_ppm ?? null,
      newlyEvaluated: diff.newlyEvaluatedSegments.includes(seg),
    };
  }

  // Build the complete 12-segment timeline across the evaluated window.
  const [winStart, winEnd] = manifest.windowSegments;
  const timeline = [];
  for (let seg = winStart; seg <= winEnd; seg++) {
    const in1 = diff.run1.inferredSegments.includes(seg);
    const in2 = diff.run2.inferredSegments.includes(seg);
    const skip2 = diff.run2.budgetSkippedSegments.includes(seg);
    let state1 = "cascade_skipped";
    if (in1) state1 = "inferred";
    else if (diff.run1.budgetSkippedSegments.includes(seg)) state1 = "budget_skipped";
    let state2 = "cascade_skipped";
    if (in2) state2 = in1 ? "inferred" : "newly_inferred";
    else if (skip2) state2 = "budget_skipped";
    timeline.push({
      segment: seg,
      seconds: seg / manifest.fps,
      state1,
      state2,
    });
  }

  return {
    digest: sha(manifestBytes),
    site: manifest.site,
    sensorId: manifest.sensorId,
    fps: manifest.fps,
    width: report2.width,
    height: report2.height,
    windowSegments: manifest.windowSegments,
    detector: {
      modelId: manifest.detectorModelId,
      generation: manifest.detectorGeneration,
      packageSha256: manifest.detectorPackageSha256,
      packageBytes: manifest.detectorPackageBytes,
      minimumScorePpm: report2.detector_cascade.minimum_score_ppm,
      minimumIoUPpm: report2.detector_cascade.minimum_association_iou_ppm,
      framesPerTrack: manifest.framesPerTrack,
    },
    budget1: {
      ...diff.run1,
      reportFile: "watch-budget-1.json",
      reportBytes: report1Bytes.length,
    },
    budget2: {
      ...diff.run2,
      reportFile: "watch-budget-2.json",
      reportBytes: report2Bytes.length,
    },
    delta: {
      newlyEvaluatedSegments: diff.newlyEvaluatedSegments,
      additionalInferences: diff.additionalInferences,
      additionalExecutedMacs: diff.additionalExecutedMacs,
      additionalDetections: diff.additionalDetections,
      addedZeroDetections: diff.addedZeroDetections,
    },
    evaluatedFrames,
    timeline,
    receiptFiles: Object.entries(manifest.files).map(([name, digestHex]) => ({
      name,
      sha256: `sha256:${digestHex}`,
      bytes: read(name).length,
    })),
  };
}
