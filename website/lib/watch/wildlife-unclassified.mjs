import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const EXPECTED_FILES = [
  "garden-import.txt",
  "seg-14.jpg",
  "seg-23.jpg",
  "seg-29.jpg",
  "seg-37.jpg",
  "watch-approach-probe.json",
  "watch-default.json",
  "watch-peak-probe.json",
  "wildlife.mjpeg",
  "wildlife.mp4",
];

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

function subpixelBoxToPixels(box, width, height) {
  const [x1, y1, x2, y2] = box;
  const px1 = Math.max(0, Math.min(width, x1 / 256));
  const py1 = Math.max(0, Math.min(height, y1 / 256));
  const px2 = Math.max(0, Math.min(width, x2 / 256));
  const py2 = Math.max(0, Math.min(height, y2 / 256));
  return {
    x: Number(px1.toFixed(1)),
    y: Number(py1.toFixed(1)),
    w: Number(Math.max(0, px2 - px1).toFixed(1)),
    h: Number(Math.max(0, py2 - py1).toFixed(1)),
  };
}

function extractBoxesBySegment(report) {
  const map = new Map();
  for (const cand of report.candidates ?? []) {
    for (const ev of cand.evidence ?? []) {
      const list = map.get(ev.segment) ?? [];
      list.push({
        trackId: cand.track_id,
        cxcywh: ev.track_box_cxcywh,
        capsuleDigest: ev.capsule_digest,
      });
      map.set(ev.segment, list);
    }
  }
  return map;
}

/**
 * Pure summary comparing the canonical unchanged watch result against the two read-only
 * diagnostic sensitivity probes on the exact same retained wildlife import.
 */
export function summarizeWildlifeEvidence(defaultWatch, peakWatch, approachWatch) {
  assert.equal(defaultWatch.import_identity, peakWatch.import_identity, "peak probe must share import_identity");
  assert.equal(defaultWatch.import_identity, approachWatch.import_identity, "approach probe must share import_identity");
  assert.equal(defaultWatch.foreground_boxes, 0, "canonical wildlife watch must keep 0 foreground boxes");
  assert.equal(defaultWatch.confirmed_tracks, 0, "canonical wildlife watch must keep 0 confirmed zone tracks");
  assert.equal(defaultWatch.candidate_count, 0, "canonical wildlife watch must keep 0 candidates");
  assert.equal(defaultWatch.detector_cascade.inference_count, 0, "canonical wildlife watch must keep 0 cascade inferences");
  assert.equal(defaultWatch.event_kind, "unclassified", "canonical event kind must remain unclassified");
  assert.equal(defaultWatch.event_state, "indeterminate", "canonical event state must remain indeterminate");
  assert.equal(defaultWatch.absence_certifiable, false, "canonical watch must never certify physical absence");
  assert.equal(defaultWatch.corroborated, false, "canonical watch must remain uncorroborated");
  assert.equal(defaultWatch.alert_authorized, false, "canonical watch must never authorize an alert");

  for (const probe of [peakWatch, approachWatch]) {
    assert.equal(probe.event_kind, "unclassified", "diagnostic probes must keep unclassified event_kind");
    assert.equal(probe.event_state, "indeterminate", "diagnostic probes must keep indeterminate event_state");
    assert.equal(probe.absence_certifiable, false, "diagnostic probes must keep absence_certifiable false");
    assert.equal(probe.alert_authorized, false, "diagnostic probes must never authorize alerts");
  }

  const peakInferred = peakWatch.detector_cascade.frames.filter((f) => f.status === "inferred");
  const approachInferred = approachWatch.detector_cascade.frames.filter((f) => f.status === "inferred");
  const peakFrame29 = peakInferred.find((f) => f.segment === 29);
  assert.ok(peakFrame29, "peak probe must evaluate segment 29");
  assert.equal((peakFrame29.detections ?? []).length, 0, "MOD-YOLOXNANO-001 returns 0 detections on segment 29");

  const approachFrame14 = approachInferred.find((f) => f.segment === 14);
  assert.ok(approachFrame14, "approach probe must evaluate segment 14");
  const approachDets14 = (approachFrame14.detections ?? []).map((d) => ({
    label: d.label,
    score: Number(d.score.toFixed(3)),
    boxPx: subpixelBoxToPixels(d.bounds_subpixel, approachWatch.width, approachWatch.height),
  }));
  assert.ok(approachDets14.length > 0, "approach probe segment 14 must contain unassociated frame detections");

  const associatedInPeak = (peakWatch.candidates ?? []).flatMap((c) =>
    (c.class_evidence ?? []).filter((e) => e.outcome === "associated" || e.supports === true),
  );
  const associatedInApproach = (approachWatch.candidates ?? []).flatMap((c) =>
    (c.class_evidence ?? []).filter((e) => e.outcome === "associated" || e.supports === true),
  );
  assert.equal(associatedInPeak.length, 0, "peak probe must have 0 associated class evidence");
  assert.equal(associatedInApproach.length, 0, "approach probe must have 0 associated class evidence");

  const witnessRecord = defaultWatch.coverage?.records?.[0]?.zones?.[0];
  assert.ok(witnessRecord, "canonical watch must carry a coverage witness record");
  const witness = witnessRecord.witnesses?.[0];
  assert.ok(witness, "canonical watch must carry a negative coverage witness");

  return {
    canonical: {
      planDigest: defaultWatch.plan_digest,
      analysisDigest: defaultWatch.analysis_digest,
      policyDigest: defaultWatch.policy_digest,
      foregroundBoxes: defaultWatch.foreground_boxes,
      confirmedTracks: defaultWatch.confirmed_tracks,
      candidateCount: defaultWatch.candidate_count,
      inferenceCount: defaultWatch.detector_cascade.inference_count,
      cascadeSkippedCount: defaultWatch.detector_cascade.cascade_skipped_segments.length,
      eventKind: defaultWatch.event_kind,
      eventState: defaultWatch.event_state,
      absenceCertifiable: defaultWatch.absence_certifiable,
      witnessRange: [witness.first_segment, witness.last_segment],
      witnessFrames: witness.frames,
      witnessDigest: witness.witness.witnessDigest,
      negativePredicate: witness.witness.negativePredicate,
      uncovered: (witnessRecord.uncovered ?? []).map((u) => ({
        reason: u.reason,
        firstSegment: u.first_segment,
        lastSegment: u.last_segment,
      })),
    },
    peakProbe: {
      settings: "pixel-threshold=20, min-region-pixels=8",
      foregroundBoxes: peakWatch.foreground_boxes,
      confirmedTracks: peakWatch.confirmed_tracks,
      candidateCount: peakWatch.candidate_count,
      inferredSegments: peakWatch.detector_cascade.inferred_segments,
      executedMacs: peakFrame29.executed_macs,
      detectionsCount: (peakFrame29.detections ?? []).length,
      classEvidenceOutcome: peakWatch.candidates[0]?.class_evidence?.[0]?.outcome ?? "no_association",
      eventKind: peakWatch.event_kind,
      eventState: peakWatch.event_state,
    },
    approachProbe: {
      settings: "pixel-threshold=15, min-region-pixels=6",
      foregroundBoxes: approachWatch.foreground_boxes,
      confirmedTracks: approachWatch.confirmed_tracks,
      candidateCount: approachWatch.candidate_count,
      inferredSegments: approachWatch.detector_cascade.inferred_segments,
      executedMacs: approachInferred.reduce((sum, f) => sum + (f.executed_macs ?? 0), 0),
      segment14Detections: approachDets14,
      classEvidenceOutcome: approachWatch.candidates[0]?.class_evidence?.[0]?.outcome ?? "no_association",
      eventKind: approachWatch.event_kind,
      eventState: approachWatch.event_state,
    },
  };
}

/**
 * Load and cryptographically verify all native wildlife-unclassified exhibit artifacts.
 * Fails closed on any hash mismatch, forged report, missing still, leaked host path,
 * or departure from the unchanged zero confirmed zone-track canonical watch result.
 */
export function readWildlifeUnclassified(dir, evidenceDir = null) {
  const manifestBuf = readFileSync(join(dir, "replay.json"));
  const manifestText = manifestBuf.toString("utf8");
  assert.ok(!HOST_PATH_RE.test(manifestText), "replay.json must not contain host paths");
  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.schema, "fss.juniper_wildlife_unclassified.v1", "unexpected manifest schema");
  assert.equal(manifest.site, "site:juniper-demo", "unexpected deployment site");
  assert.equal(manifest.sensor, "sensor:garden", "unexpected sensor");
  assert.equal(manifest.detectorPackage.packageDigest, MODEL_PIN, "unexpected YOLOX-Nano package pin");
  assert.equal(manifest.detectorPackage.containsRaccoonClass, false, "COCO-80 has no raccoon class");

  const actualKeys = Object.keys(manifest.files ?? {}).sort();
  assert.deepEqual(actualKeys, EXPECTED_FILES, "unexpected file inventory in wildlife-unclassified/replay.json");

  const blobs = {};
  for (const name of EXPECTED_FILES) {
    const buf = readFileSync(join(dir, name));
    const entry = manifest.files[name];
    assert.equal(buf.length, entry.bytes, `${name} byte size mismatch`);
    assert.equal(sha256Hex(buf), entry.sha256, `${name} SHA-256 mismatch`);
    if (name.endsWith(".json") || name.endsWith(".txt")) {
      const txt = buf.toString("utf8");
      assert.ok(!HOST_PATH_RE.test(txt), `${name} must not contain host paths`);
      assert.ok(!/\balder\b/i.test(txt), `${name} must not contain retired estate name`);
    }
    blobs[name] = buf;
  }

  const importKv = parseKv(blobs["garden-import.txt"].toString("utf8"));
  assert.equal(importKv.import_identity, manifest.importIdentity, "garden-import.txt import_identity mismatch");
  assert.equal(importKv.import_root, manifest.importRoot, "garden-import.txt import_root mismatch");
  assert.equal(importKv.input_sha256, `sha256:${manifest.files["wildlife.mjpeg"].sha256}`, "imported MJPEG SHA-256 mismatch");
  assert.equal(importKv.segment_count, "48", "expected 48 native MJPEG segments");

  // Verify every extracted JPEG plate matches the exact raw JPEG bytes inside wildlife.mjpeg.
  const mjpegFrames = splitMjpegFrames(blobs["wildlife.mjpeg"]);
  assert.equal(mjpegFrames.length, 48, "wildlife.mjpeg must contain exactly 48 JPEG frames");
  for (const seg of manifest.keySegments) {
    const stillName = `seg-${seg}.jpg`;
    assert.ok(blobs[stillName], `missing key segment still ${stillName}`);
    assert.ok(
      blobs[stillName].equals(mjpegFrames[seg]),
      `${stillName} must match exact imported JPEG bytes at segment ${seg}`,
    );
  }

  const defaultWatch = JSON.parse(blobs["watch-default.json"].toString("utf8"));
  const peakWatch = JSON.parse(blobs["watch-peak-probe.json"].toString("utf8"));
  const approachWatch = JSON.parse(blobs["watch-approach-probe.json"].toString("utf8"));

  assert.equal(defaultWatch.import_identity, manifest.importIdentity, "default watch import_identity mismatch");
  assert.equal(defaultWatch.detector_cascade.package_digest, MODEL_PIN, "default watch detector pin mismatch");
  assert.equal(peakWatch.detector_cascade.package_digest, MODEL_PIN, "peak probe detector pin mismatch");
  assert.equal(approachWatch.detector_cascade.package_digest, MODEL_PIN, "approach probe detector pin mismatch");

  // When public/evidence/wildlife.json is available (at build/test time), verify bit-for-bit identity!
  if (evidenceDir) {
    const origBuf = readFileSync(join(evidenceDir, "wildlife.json"));
    assert.equal(sha256Hex(origBuf), manifest.sourceReferences.evidenceReportSha256, "evidence/wildlife.json digest drift");
    const origWatch = JSON.parse(origBuf.toString("utf8"));
    assert.equal(defaultWatch.import_identity, origWatch.import_identity, "import_identity drift vs evidence/wildlife.json");
    assert.equal(defaultWatch.plan_digest, origWatch.plan_digest, "plan_digest drift vs evidence/wildlife.json");
    assert.equal(defaultWatch.analysis_digest, origWatch.analysis_digest, "analysis_digest drift vs evidence/wildlife.json");
    assert.equal(defaultWatch.confirmed_tracks, origWatch.confirmed_tracks, "confirmed_tracks drift vs evidence/wildlife.json");
  }

  const summary = summarizeWildlifeEvidence(defaultWatch, peakWatch, approachWatch);
  const peakBoxes = extractBoxesBySegment(peakWatch);
  const approachBoxes = extractBoxesBySegment(approachWatch);

  const approachDetBySeg = new Map();
  for (const f of approachWatch.detector_cascade.frames) {
    if (f.status === "inferred") {
      approachDetBySeg.set(
        f.segment,
        (f.detections ?? []).map((d) => ({
          label: d.label,
          score: Number(d.score.toFixed(3)),
          boxPx: subpixelBoxToPixels(d.bounds_subpixel, approachWatch.width, approachWatch.height),
        })),
      );
    }
  }

  const segments = manifest.scriptedTimeline.map((row) => {
    const seg = row.segment;
    const isWarmup = seg <= 3;
    const isLatency = seg >= 46;
    const canonicalStatus = isWarmup
      ? "background_warmup"
      : isLatency
        ? "confirmation_latency"
        : "covered_zero_tracks";
    return {
      ...row,
      canonicalStatus,
      canonicalForegroundBoxes: 0,
      peakBoxes: peakBoxes.get(seg) ?? [],
      approachBoxes: approachBoxes.get(seg) ?? [],
      peakModelEvaluated: seg === 29,
      peakModelDetections: [],
      approachModelEvaluated: approachDetBySeg.has(seg),
      approachModelDetections: approachDetBySeg.get(seg) ?? [],
      stillUrl: manifest.keySegments.includes(seg)
        ? `/watch/wildlife-unclassified/seg-${seg}.jpg`
        : null,
    };
  });

  const digest = sha256Hex(manifestBuf).slice(0, 16);

  return {
    digest,
    site: manifest.site,
    sensor: manifest.sensor,
    stream: manifest.stream,
    nativeFps: manifest.nativeFps,
    durationSeconds: manifest.durationSeconds,
    dimensions: manifest.dimensions,
    importIdentity: manifest.importIdentity,
    importRoot: manifest.importRoot,
    detectorPackage: manifest.detectorPackage,
    sceneLabel: manifest.sceneLabel,
    bestAvailableRecord: {
      ...manifest.bestAvailableRecord,
      stillUrl: `/watch/wildlife-unclassified/${manifest.bestAvailableRecord.still}`,
    },
    keySegments: manifest.keySegments,
    film: {
      url: "/watch/wildlife-unclassified/wildlife.mp4",
      sha256: manifest.files["wildlife.mp4"].sha256,
      bytes: manifest.files["wildlife.mp4"].bytes,
      posterUrl: `/watch/wildlife-unclassified/seg-${manifest.bestAvailableRecord.segment}.jpg`,
    },
    summary,
    segments,
    links: [
      { label: "Manifest (replay.json)", href: "/watch/wildlife-unclassified/replay.json" },
      { label: "Canonical watch (0 tracks)", href: "/watch/wildlife-unclassified/watch-default.json" },
      { label: "Peak diagnostic probe (seg 29)", href: "/watch/wildlife-unclassified/watch-peak-probe.json" },
      { label: "Approach probe (segs 14 & 15)", href: "/watch/wildlife-unclassified/watch-approach-probe.json" },
      { label: "Garden import receipt", href: "/watch/wildlife-unclassified/garden-import.txt" },
      { label: "Imported MJPEG (48 frames)", href: "/watch/wildlife-unclassified/wildlife.mjpeg" },
      { label: "Best-record JPEG (seg 29)", href: "/watch/wildlife-unclassified/seg-29.jpg" },
    ],
  };
}
