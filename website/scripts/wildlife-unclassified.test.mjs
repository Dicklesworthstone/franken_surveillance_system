import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  readWildlifeUnclassified,
  summarizeWildlifeEvidence,
} from "../lib/watch/wildlife-unclassified.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const dir = join(web, "public/watch/wildlife-unclassified");
const evidenceDir = join(web, "public/evidence");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function withTempCopy(fn) {
  const scratch = mkdtempSync(join(tmpdir(), "fss-wildlife-unclassified-test-"));
  try {
    cpSync(dir, scratch, { recursive: true });
    return fn(scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function rehashManifestFile(root, filename) {
  const manifestPath = join(root, "replay.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const buf = readFileSync(join(root, filename));
  manifest.files[filename] = {
    sha256: sha256Hex(buf),
    bytes: buf.length,
  };
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
}

test("wildlife-unclassified verifies unchanged zero confirmed zone-track canonical import and both diagnostic probes", () => {
  const replay = readWildlifeUnclassified(dir, evidenceDir);
  assert.equal(replay.sceneLabel.subject, "Raccoon");
  assert.equal(replay.summary.canonical.foregroundBoxes, 0);
  assert.equal(replay.summary.canonical.confirmedTracks, 0);
  assert.equal(replay.summary.canonical.candidateCount, 0);
  assert.equal(replay.summary.canonical.inferenceCount, 0);
  assert.equal(replay.summary.canonical.eventKind, "unclassified");
  assert.equal(replay.summary.canonical.eventState, "indeterminate");
  assert.equal(replay.summary.canonical.absenceCertifiable, false);
  assert.equal(replay.bestAvailableRecord.segment, 29);
  assert.equal(replay.summary.peakProbe.detectionsCount, 0);
  assert.equal(replay.summary.peakProbe.classEvidenceOutcome, "no_association");
  assert.equal(replay.summary.approachProbe.segment14Detections[0].label, "bird");
  assert.equal(replay.summary.approachProbe.classEvidenceOutcome, "no_association");
  assert.equal(replay.detectorPackage.containsRaccoonClass, false);
});

test("summarizeWildlifeEvidence refuses any non-zero canonical confirmed zone-track drift", () => {
  const def = JSON.parse(readFileSync(join(dir, "watch-default.json"), "utf8"));
  const peak = JSON.parse(readFileSync(join(dir, "watch-peak-probe.json"), "utf8"));
  const approach = JSON.parse(readFileSync(join(dir, "watch-approach-probe.json"), "utf8"));

  const forgedTracks = structuredClone(def);
  forgedTracks.confirmed_tracks = 1;
  assert.throws(
    () => summarizeWildlifeEvidence(forgedTracks, peak, approach),
    /must keep 0 confirmed zone tracks/,
  );

  const forgedClass = structuredClone(peak);
  forgedClass.event_kind = "raccoon";
  assert.throws(
    () => summarizeWildlifeEvidence(def, forgedClass, approach),
    /must keep unclassified event_kind/,
  );
});

test("wildlife-unclassified verifier catches forged JPEG plate that disagrees with imported wildlife.mjpeg", () => {
  withTempCopy((root) => {
    const stillPath = join(root, "seg-29.jpg");
    const raw = Buffer.from(readFileSync(stillPath));
    raw[raw.length - 5] ^= 0xff;
    writeFileSync(stillPath, raw);
    rehashManifestFile(root, "seg-29.jpg");
    assert.throws(
      () => readWildlifeUnclassified(root),
      /seg-29\.jpg must match exact imported JPEG bytes at segment 29/,
    );
  });
});

test("wildlife-unclassified verifier catches forged watch-default.json claiming absence_certifiable=true", () => {
  withTempCopy((root) => {
    const defPath = join(root, "watch-default.json");
    const def = JSON.parse(readFileSync(defPath, "utf8"));
    def.absence_certifiable = true;
    writeFileSync(defPath, JSON.stringify(def));
    rehashManifestFile(root, "watch-default.json");
    assert.throws(
      () => readWildlifeUnclassified(root),
      /must never certify physical absence/,
    );
  });
});
