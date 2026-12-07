import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readBounceStrobes } from "../lib/watch/bounce-strobes.mjs";

const BUNDLE = fileURLToPath(new URL("../public/watch/bounce-strobes", import.meta.url));

test("verifies six chronophotograph exposures against film PTS, pass.js physics, and single floor composite", () => {
  const data = readBounceStrobes(BUNDLE);
  assert.equal(data.exposures.length, 6);
  assert.deepEqual(
    data.exposures.map((e) => e.frame),
    [19, 23, 27, 30, 34, 38],
  );
  assert.equal(data.floorSingleCompositeProof.floorCompositeCount, 1);
  assert.equal(data.floorSingleCompositeProof.maxAbsChannelDiffAcrossControls, 0);
  assert.ok(data.floorSingleCompositeProof.controlPatches.every((p) => p.changedPixels === 0));

  // Verify release -> floor contact -> catch progression is readable from timestamps and contacts.
  assert.equal(data.exposures[0].contacts, 0);
  assert.equal(data.exposures[2].contacts, 0);
  assert.equal(data.exposures[3].contacts, 1);
  assert.equal(data.exposures[5].phase, "Caught");
});

test("detects tampering with the chronophotograph or an original camera pair image", () => {
  const tmp = mkdtempSync(join(tmpdir(), "fss-bounce-strobes-tamper-"));
  try {
    cpSync(BUNDLE, tmp, { recursive: true });
    const target = join(tmp, "garden-27.jpg");
    const orig = readFileSync(target);
    const flipped = Buffer.from(orig);
    flipped[flipped.length - 1] ^= 0xff;
    writeFileSync(target, flipped);
    assert.throws(() => readBounceStrobes(tmp), /SHA-256 mismatch/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
