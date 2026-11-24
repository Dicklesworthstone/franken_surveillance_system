import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const MODEL_PIN = "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74";
const HOST_PATH_RE = /\/(?:data|home|tmp|Users)\//;

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function parseKv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return out;
}

function splitMjpegFrames(buf) {
  const frames = [];
  let pos = 0;
  while (pos < buf.length) {
    const start = buf.indexOf(Buffer.from([0xff, 0xd8]), pos);
    if (start < 0) break;
    const end = buf.indexOf(Buffer.from([0xff, 0xd9]), start + 2);
    if (end < 0) break;
    frames.push(buf.subarray(start, end + 2));
    pos = end + 2;
  }
  return frames;
}

function subpixelBox(box, w = 160, h = 90) {
  const [x1, y1, x2, y2] = box;
  const px1 = Math.max(0, Math.min(w, x1 / 256));
  const py1 = Math.max(0, Math.min(h, y1 / 256));
  const px2 = Math.max(0, Math.min(w, x2 / 256));
  const py2 = Math.max(0, Math.min(h, y2 / 256));
  return {
    x: Number(px1.toFixed(1)),
    y: Number(py1.toFixed(1)),
    w: Number(Math.max(0, px2 - px1).toFixed(1)),
    h: Number(Math.max(0, py2 - py1).toFixed(1)),
  };
}

function formatDetections(rawDets, takeId, importIdentity, segment, sourceKind) {
  return (rawDets ?? []).map((d) => ({
    takeId,
    importIdentity,
    segment,
    sourceKind,
    label: d.label,
    score: Number(d.score.toFixed(3)),
    boundsSubpixel: d.bounds_subpixel,
    boxPx: subpixelBox(d.bounds_subpixel),
  }));
}

/**
 * Pure strict-isolation accessor: returns ONLY detections natively bound to the requested
 * take's own importIdentity and exact segment. Never transfers labels between takes or frames.
 */
export function resolveTakeSegmentEvidence(replay, takeId, segment, includeRequested = true) {
  const take = replay.takes[takeId];
  assert.ok(take, `unknown takeId: ${takeId}`);
  const cell = take.comparisons[String(segment)];
  assert.ok(cell, `unsupported comparison segment ${segment} for take ${takeId}`);

  // Enforce strict import binding on every returned box.
  for (const box of [...cell.motionDetections, ...cell.requestedDetections]) {
    assert.equal(box.takeId, takeId, "cross-take box contamination detected");
    assert.equal(box.importIdentity, take.importIdentity, "import_identity mismatch on box");
    assert.equal(box.segment, segment, "segment mismatch on box");
  }

  if (cell.motionTriggeredStatus === "inferred") {
    return {
      takeId,
      importIdentity: take.importIdentity,
      segment,
      source: "motion_triggered_watch",
      missingMotionSample: false,
      detections: cell.motionDetections,
      summary: `Motion-triggered watch inferred segment ${segment} (${cell.motionDetections.length} detections).`,
    };
  }

  if (includeRequested && cell.requestedDetections.length > 0) {
    return {
      takeId,
      importIdentity: take.importIdentity,
      segment,
      source: cell.requestedSourceKind,
      missingMotionSample: true,
      detections: cell.requestedDetections,
      summary: `Motion-triggered watch skipped segment ${segment} (${cell.motionTriggeredStatus}); showing ${cell.requestedSourceLabel} (${cell.requestedDetections.length} detections).`,
    };
  }

  return {
    takeId,
    importIdentity: take.importIdentity,
    segment,
    source: "none",
    missingMotionSample: true,
    detections: [],
    summary: `No motion-triggered sample at segment ${segment} (${cell.motionTriggeredStatus}) and no separate inspection available for this view.`,
  };
}

/**
 * Load and cryptographically verify both independent garden-camera takes, their exact
 * fss-file extract plates, canonical motion-triggered watch reports, and requested/extended
 * native inspections at 1.00 s (seg 4) and 1.75 s (seg 7).
 */
export function readCompareTakes(dir, courtDir = null) {
  const manifestBuf = readFileSync(join(dir, "replay.json"));
  const manifestText = manifestBuf.toString("utf8");
  assert.ok(!HOST_PATH_RE.test(manifestText), "replay.json must not contain host paths");
  assert.ok(!/\balder\b/i.test(manifestText), "replay.json must not contain retired estate name");

  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.schema, "fss.juniper_compare_takes.v1", "unexpected compare-takes schema");
  assert.equal(manifest.site, "site:juniper-demo", "unexpected site");
  assert.equal(manifest.sensor, "sensor:garden", "unexpected sensor");
  assert.equal(manifest.detectorPackage.packageDigest, MODEL_PIN, "unexpected YOLOX-Nano pin");
  assert.equal(manifest.defaultStopSeconds, 1.75, "default stop must be 1.75 s");
  assert.equal(manifest.defaultStopSegment, 7, "default stop segment must be 7");
  assert.deepEqual(manifest.compareSegments, [4, 7], "must compare 1.00 s (seg 4) and 1.75 s (seg 7)");

  const blobs = new Map();
  for (const [name, meta] of Object.entries(manifest.files ?? {})) {
    const buf = readFileSync(join(dir, name));
    assert.equal(buf.length, meta.bytes, `${name} byte length mismatch`);
    assert.equal(sha256Hex(buf), meta.sha256, `${name} SHA-256 mismatch`);
    if (name.endsWith(".json") || name.endsWith(".txt")) {
      const txt = buf.toString("utf8");
      assert.ok(!HOST_PATH_RE.test(txt), `${name} must not contain host paths`);
      assert.ok(!/\balder\b/i.test(txt), `${name} must not contain retired estate name`);
    }
    blobs.set(name, buf);
  }

  const earlierMeta = manifest.takes.earlier;
  const currentMeta = manifest.takes.current;
  assert.ok(earlierMeta && currentMeta, "both earlier and current takes are required");
  assert.notEqual(
    earlierMeta.importIdentity,
    currentMeta.importIdentity,
    "earlier and current takes must remain independent imports",
  );
  assert.notEqual(
    earlierMeta.mjpegSha256,
    currentMeta.mjpegSha256,
    "earlier and current MJPEG bytes must differ",
  );
  assert.notEqual(
    earlierMeta.filmSha256,
    currentMeta.filmSha256,
    "earlier and current MP4 films must differ",
  );

  const builtTakes = {};
  for (const takeId of ["earlier", "current"]) {
    const meta = manifest.takes[takeId];
    const mjpegBuf = blobs.get(meta.mjpegFile);
    const filmBuf = blobs.get(meta.filmFile);
    assert.equal(sha256Hex(mjpegBuf), meta.mjpegSha256, `${takeId} MJPEG digest mismatch`);
    assert.equal(sha256Hex(filmBuf), meta.filmSha256, `${takeId} film digest mismatch`);

    const impKv = parseKv(blobs.get(meta.importReceipt).toString("utf8"));
    assert.equal(impKv.import_identity, meta.importIdentity, `${takeId} import receipt mismatch`);
    assert.equal(impKv.input_sha256, `sha256:${meta.mjpegSha256}`, `${takeId} import input hash mismatch`);
    assert.equal(impKv.segment_count, "16", `${takeId} expected 16 segments`);

    const watch = JSON.parse(blobs.get(meta.watchReport).toString("utf8"));
    assert.equal(watch.import_identity, meta.importIdentity, `${takeId} watch import_identity mismatch`);
    assert.equal(watch.detector_cascade.package_digest, MODEL_PIN, `${takeId} watch detector pin mismatch`);
    assert.equal(watch.event_kind, "unclassified", `${takeId} watch event_kind must remain unclassified`);
    assert.equal(watch.absence_certifiable, false, `${takeId} watch must keep absence_certifiable false`);

    const mjpegFrames = splitMjpegFrames(mjpegBuf);
    assert.equal(mjpegFrames.length, 16, `${takeId} MJPEG must have 16 frames`);

    const segments = {};
    for (const seg of manifest.compareSegments) {
      const segMeta = meta.segments[String(seg)];
      const nativeBuf = blobs.get(segMeta.nativeFile);
      const extKv = parseKv(blobs.get(segMeta.extractReceipt).toString("utf8"));
      assert.equal(extKv.import_identity, meta.importIdentity, `${takeId} seg ${seg} extract import mismatch`);
      assert.equal(Number(extKv.extracted_segment), seg, `${takeId} seg ${seg} extract segment mismatch`);
      assert.equal(
        extKv.extracted_sha256,
        `sha256:${sha256Hex(nativeBuf)}`,
        `${takeId} seg ${seg} extracted_sha256 disagrees with JPEG bytes`,
      );
      assert.ok(
        nativeBuf.equals(mjpegFrames[seg]),
        `${segMeta.nativeFile} does not match frame ${seg} inside ${meta.mjpegFile}`,
      );
      segments[String(seg)] = {
        ...segMeta,
        nativeUrl: `/watch/compare-takes/${segMeta.nativeFile}`,
        filmStillUrl: `/watch/compare-takes/${segMeta.filmStillFile}`,
        extractReceiptUrl: `/watch/compare-takes/${segMeta.extractReceipt}`,
      };
    }

    // Build exact per-segment motion-triggered vs requested-frame comparison records bound ONLY to this take!
    const inferredBySeg = new Map();
    for (const f of watch.detector_cascade.frames ?? []) {
      if (f.status === "inferred") inferredBySeg.set(f.segment, f);
    }

    let currentInspSeg4 = null;
    let currentExtSeg7 = null;
    if (takeId === "current") {
      currentInspSeg4 = JSON.parse(blobs.get(meta.extraReports.requestedSeg4).toString("utf8"));
      assert.equal(currentInspSeg4.source_import, meta.importIdentity, "seg4 inspection import mismatch");
      assert.equal(currentInspSeg4.package_digest, MODEL_PIN, "seg4 inspection model pin mismatch");
      assert.equal(currentInspSeg4.frames[0].segment, 4, "seg4 inspection must target segment 4");

      currentExtSeg7 = JSON.parse(blobs.get(meta.extraReports.extendedSeg7).toString("utf8"));
      assert.equal(currentExtSeg7.import_identity, meta.importIdentity, "seg7 extended watch import mismatch");
      assert.equal(currentExtSeg7.detector_cascade.package_digest, MODEL_PIN, "seg7 extended model pin mismatch");
    }

    const comparisons = {};
    for (const seg of manifest.compareSegments) {
      const motionFrame = inferredBySeg.get(seg) ?? null;
      const motionStatus = motionFrame
        ? "inferred"
        : (watch.detector_cascade.budget_skipped_segments ?? []).includes(seg)
          ? "budget_skipped"
          : "cascade_skipped";
      const motionDetections = motionFrame
        ? formatDetections(motionFrame.detections, takeId, meta.importIdentity, seg, "motion_triggered_watch")
        : [];

      let requestedDetections = [];
      let requestedSourceKind = null;
      let requestedSourceLabel = null;
      let requestedReportUrl = null;

      if (takeId === "current" && seg === 4 && currentInspSeg4) {
        requestedDetections = formatDetections(
          currentInspSeg4.frames[0].detections,
          takeId,
          meta.importIdentity,
          4,
          "requested_package_detect",
        );
        requestedSourceKind = "requested_package_detect";
        requestedSourceLabel = "requested-frame package-detect (seg 4)";
        requestedReportUrl = `/watch/compare-takes/${meta.extraReports.requestedSeg4}`;
      } else if (takeId === "current" && seg === 7 && currentExtSeg7) {
        const f7 = (currentExtSeg7.detector_cascade.frames ?? []).find(
          (f) => f.segment === 7 && f.status === "inferred",
        );
        assert.ok(f7, "current extended watch must evaluate segment 7");
        requestedDetections = formatDetections(
          f7.detections,
          takeId,
          meta.importIdentity,
          7,
          "extended_cascade_watch",
        );
        requestedSourceKind = "extended_cascade_watch";
        requestedSourceLabel = "extended-cascade watch (frames-per-track=2, seg 7)";
        requestedReportUrl = `/watch/compare-takes/${meta.extraReports.extendedSeg7}`;
      }

      comparisons[String(seg)] = {
        segment: seg,
        seconds: Number((seg / manifest.nativeFps).toFixed(2)),
        motionTriggeredStatus: motionStatus,
        motionDetections,
        requestedDetections,
        requestedSourceKind,
        requestedSourceLabel,
        requestedReportUrl,
      };
    }

    builtTakes[takeId] = {
      ...meta,
      filmUrl: `/watch/compare-takes/${meta.filmFile}`,
      mjpegUrl: `/watch/compare-takes/${meta.mjpegFile}`,
      watchUrl: `/watch/compare-takes/${meta.watchReport}`,
      importReceiptUrl: `/watch/compare-takes/${meta.importReceipt}`,
      inferredSegments: watch.detector_cascade.inferred_segments,
      budgetSkippedSegments: watch.detector_cascade.budget_skipped_segments,
      candidateCount: watch.candidate_count,
      segments,
      comparisons,
    };
  }

  // Enforce the exact domain invariants:
  // 1. Earlier seg 7 has motion-triggered bicycle proposal; earlier seg 4 has NO motion-triggered sample.
  assert.equal(builtTakes.earlier.comparisons["4"].motionTriggeredStatus, "cascade_skipped");
  assert.equal(builtTakes.earlier.comparisons["7"].motionTriggeredStatus, "inferred");
  assert.ok(
    builtTakes.earlier.comparisons["7"].motionDetections.some((d) => d.label === "bicycle"),
    "earlier take seg 7 must contain the retained bicycle false-positive proposal",
  );

  // 2. Current take has NO motion-triggered sample at seg 4 OR seg 7, and ZERO bicycle detections in either report!
  assert.equal(builtTakes.current.comparisons["4"].motionTriggeredStatus, "cascade_skipped");
  assert.equal(builtTakes.current.comparisons["7"].motionTriggeredStatus, "cascade_skipped");
  assert.ok(
    !builtTakes.current.comparisons["4"].requestedDetections.some((d) => d.label === "bicycle"),
    "current take seg 4 must not transfer or emit a bicycle label",
  );
  assert.ok(
    !builtTakes.current.comparisons["7"].requestedDetections.some((d) => d.label === "bicycle"),
    "current take seg 7 must not transfer or emit a bicycle label",
  );
  assert.equal(builtTakes.current.comparisons["4"].requestedDetections.length, 2);
  assert.equal(builtTakes.current.comparisons["7"].requestedDetections.length, 2);

  // Cross-check against public/court when available at build/test time.
  if (courtDir) {
    const earlierFrameBuf = readFileSync(join(courtDir, "earlier/frame.jpg"));
    assert.ok(
      blobs.get("earlier-seg-7.jpg").equals(earlierFrameBuf),
      "earlier-seg-7.jpg drifted from public/court/earlier/frame.jpg",
    );
    const currentSampleBuf = readFileSync(join(courtDir, "garden-sample.jpg"));
    assert.ok(
      blobs.get("current-seg-4.jpg").equals(currentSampleBuf),
      "current-seg-4.jpg drifted from public/court/garden-sample.jpg",
    );
  }

  const digest = sha256Hex(manifestBuf).slice(0, 16);
  const replay = {
    digest,
    site: manifest.site,
    sensor: manifest.sensor,
    stream: manifest.stream,
    cameraPose: manifest.cameraPose,
    nativeFps: manifest.nativeFps,
    filmFps: manifest.filmFps,
    durationSeconds: manifest.durationSeconds,
    defaultStopSeconds: manifest.defaultStopSeconds,
    defaultStopSegment: manifest.defaultStopSegment,
    compareSegments: manifest.compareSegments,
    detectorPackage: manifest.detectorPackage,
    takes: builtTakes,
    manifestUrl: "/watch/compare-takes/replay.json",
  };

  // Sanity-run the strict resolver on all 4 cells to confirm zero cross-take leakage at load time.
  for (const tid of ["earlier", "current"]) {
    for (const seg of manifest.compareSegments) {
      resolveTakeSegmentEvidence(replay, tid, seg, false);
      resolveTakeSegmentEvidence(replay, tid, seg, true);
    }
  }

  return replay;
}
