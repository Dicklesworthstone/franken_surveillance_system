import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  readCompareTakes,
  resolveTakeSegmentEvidence,
} from "../lib/watch/compare-takes.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const dir = join(web, "public/watch/compare-takes");
const courtDir = join(web, "public/court");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function withTempCopy(fn) {
  const scratch = mkdtempSync(join(tmpdir(), "fss-compare-takes-test-"));
  try {
    cpSync(dir, scratch, { recursive: true });
    return fn(scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

test("compare-takes binds each take independently at 1.00 s and 1.75 s without transferring labels", () => {
  const replay = readCompareTakes(dir, courtDir);
  assert.notEqual(replay.takes.earlier.importIdentity, replay.takes.current.importIdentity);

  // Earlier take at 1.75 s (seg 7): motion-triggered bicycle proposal present.
  const e7 = resolveTakeSegmentEvidence(replay, "earlier", 7, true);
  assert.equal(e7.missingMotionSample, false);
  assert.ok(e7.detections.some((d) => d.label === "bicycle"));
  assert.ok(e7.detections.every((d) => d.importIdentity === replay.takes.earlier.importIdentity));

  // Earlier take at 1.00 s (seg 4): missing motion-triggered sample, zero detections.
  const e4 = resolveTakeSegmentEvidence(replay, "earlier", 4, true);
  assert.equal(e4.missingMotionSample, true);
  assert.equal(e4.detections.length, 0);

  // Current take at 1.75 s (seg 7): missing in canonical watch; extended inspection has 2 persons, 0 bicycle!
  const c7WatchOnly = resolveTakeSegmentEvidence(replay, "current", 7, false);
  assert.equal(c7WatchOnly.missingMotionSample, true);
  assert.equal(c7WatchOnly.detections.length, 0);

  const c7WithReq = resolveTakeSegmentEvidence(replay, "current", 7, true);
  assert.equal(c7WithReq.missingMotionSample, true);
  assert.equal(c7WithReq.detections.length, 2);
  assert.ok(!c7WithReq.detections.some((d) => d.label === "bicycle"));
  assert.ok(c7WithReq.detections.every((d) => d.importIdentity === replay.takes.current.importIdentity));

  // Current take at 1.00 s (seg 4): missing in canonical watch; requested package-detect has 2 persons, 0 bicycle!
  const c4WithReq = resolveTakeSegmentEvidence(replay, "current", 4, true);
  assert.equal(c4WithReq.missingMotionSample, true);
  assert.equal(c4WithReq.detections.length, 2);
  assert.ok(!c4WithReq.detections.some((d) => d.label === "bicycle"));
});

test("resolveTakeSegmentEvidence refuses cross-take label contamination", () => {
  const replay = readCompareTakes(dir);
  const poisoned = structuredClone(replay);
  poisoned.takes.current.comparisons["7"].requestedDetections.push(
    poisoned.takes.earlier.comparisons["7"].motionDetections.find((d) => d.label === "bicycle"),
  );
  assert.throws(
    () => resolveTakeSegmentEvidence(poisoned, "current", 7, true),
    /cross-take box contamination detected/,
  );
});

test("compare-takes verifier rejects swapping earlier frame JPEG into current take even with forged manifest", () => {
  withTempCopy((root) => {
    const earlierSeg7 = readFileSync(join(root, "earlier-seg-7.jpg"));
    const targetName = "current-seg-7.jpg";
    writeFileSync(join(root, targetName), earlierSeg7);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files[targetName] = { sha256: sha256Hex(earlierSeg7), bytes: earlierSeg7.length };
    manifest.takes.current.segments["7"].nativeSha256 = sha256Hex(earlierSeg7);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(
      () => readCompareTakes(root),
      /extracted_sha256 disagrees with JPEG bytes/,
    );
  });
});

test("compare-takes verifier rejects transferring bicycle label into current seg-7 report even with forged manifest", () => {
  withTempCopy((root) => {
    const repPath = join(root, "current-watch-seg7.json");
    const rep = JSON.parse(readFileSync(repPath, "utf8"));
    const f7 = rep.detector_cascade.frames.find((f) => f.segment === 7);
    f7.detections.push({
      row: 999,
      class_index: 1,
      label: "bicycle",
      score: 0.386,
      bounds_subpixel: [24556, 14166, 28351, 20519],
    });
    const forged = Buffer.from(JSON.stringify(rep));
    writeFileSync(repPath, forged);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["current-watch-seg7.json"] = { sha256: sha256Hex(forged), bytes: forged.length };
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(
      () => readCompareTakes(root),
      /must not transfer or emit a bicycle label/,
    );
  });
});
