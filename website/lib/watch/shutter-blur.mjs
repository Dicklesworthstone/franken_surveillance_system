import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const HOST_PATH_RE = /\/(?:data|home|tmp|Users)\//;
const EXPECTED_WINDOWS = ["1-30", "1-120", "1-480"];

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Pure physical & statistical consistency check across the three shutter-window receipts:
 * verifies sample timing bounds, weight sums = 1.0, stationary test-point stability,
 * monotonic blur growth with exposure duration, and blur direction/extent alignment with the
 * projected physical bounce-pass trajectory.
 */
export function verifyShutterPhysics(receiptsById) {
  const r30 = receiptsById["1-30"];
  const r120 = receiptsById["1-120"];
  const r480 = receiptsById["1-480"];
  assert.ok(r30 && r120 && r480, "all three shutter windows (1/30, 1/120, 1/480) are required");

  for (const r of [r30, r120, r480]) {
    assert.equal(r.schema, "fss.juniper_shutter_window.v1", `unexpected receipt schema for ${r.windowId}`);
    assert.equal(r.sampleTimesSeconds.length, r.sampleCount, `${r.windowId} sample time count mismatch`);
    assert.equal(r.sampleWeights.length, r.sampleCount, `${r.windowId} sample weight count mismatch`);
    assert.ok(r.sampleCount >= 9, `${r.windowId} must integrate multiple temporal samples`);

    const weightSum = r.sampleWeights.reduce((a, b) => a + b, 0);
    assert.ok(Math.abs(weightSum - 1.0) < 1e-6, `${r.windowId} sample weights must sum to 1.0, got ${weightSum}`);

    for (let i = 0; i < r.sampleTimesSeconds.length; i++) {
      const t = r.sampleTimesSeconds[i];
      assert.ok(
        t >= r.releaseInstantSeconds - 1e-7 && t <= r.windowEndSeconds + 1e-7,
        `${r.windowId} sample ${i} time ${t} outside [${r.releaseInstantSeconds}, ${r.windowEndSeconds}]`,
      );
      if (i > 0) {
        assert.ok(t > r.sampleTimesSeconds[i - 1], `${r.windowId} sample times must increase strictly`);
      }
      assert.ok(r.sampleWeights[i] > 0, `${r.windowId} sample weights must be strictly positive`);
    }

    // Stationary test point must keep identical footprint across all three shutter windows.
    assert.ok(
      r.stationaryTestPoint.footprintShiftPx <= 0.1,
      `${r.windowId} stationary test point shifted by ${r.stationaryTestPoint.footprintShiftPx} px`,
    );
    assert.equal(
      r.stationaryTestPoint.brightPixelDeltaVsT0,
      0,
      `${r.windowId} stationary test point bright-pixel footprint changed`,
    );
    assert.ok(
      r.stationaryTestPoint.linearMaxDiffVs1_480 <= 1e-4,
      `${r.windowId} stationary test point linear diff too high: ${r.stationaryTestPoint.linearMaxDiffVs1_480}`,
    );

    // Measured blur direction must align with the projected physical velocity direction.
    assert.ok(
      r.measuredBlur.directionErrorDeg <= 8.0,
      `${r.windowId} measured blur direction (${r.measuredBlur.measuredBlurDirectionDeg} deg) diverged from projected physical path (${r.physicalPath.predictedAngleDeg} deg)`,
    );
    // Measured blur extent must closely track projected physical displacement in pixels.
    assert.ok(
      r.measuredBlur.extentDifferencePx <= 4.0,
      `${r.windowId} measured blur extent (${r.measuredBlur.centroidShiftBlurExtentPx} px) diverged from physical projection (${r.physicalPath.predictedBlurExtentPx} px)`,
    );
  }

  // Monotonic blur extent and exposure tradeoff: 1/30 s > 1/120 s > 1/480 s.
  assert.ok(
    r30.measuredBlur.centroidShiftBlurExtentPx > r120.measuredBlur.centroidShiftBlurExtentPx &&
      r120.measuredBlur.centroidShiftBlurExtentPx > r480.measuredBlur.centroidShiftBlurExtentPx,
    "measured blur extent must increase strictly with shutter duration (1/480 < 1/120 < 1/30)",
  );
  assert.ok(
    r30.measuredBlur.footprintAlongPathPx > r120.measuredBlur.footprintAlongPathPx &&
      r120.measuredBlur.footprintAlongPathPx > r480.measuredBlur.footprintAlongPathPx,
    "along-path ball footprint must grow strictly with shutter duration",
  );
}

/**
 * Load and cryptographically verify the Juniper House shutter-exposure exhibit.
 */
export function readShutterBlur(dir, courtDir = null) {
  const manifestBuf = readFileSync(join(dir, "replay.json"));
  const manifestText = manifestBuf.toString("utf8");
  assert.ok(!HOST_PATH_RE.test(manifestText), "replay.json must not contain host paths");
  assert.ok(!/\balder\b/i.test(manifestText), "replay.json must not contain retired estate name");

  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.schema, "fss.juniper_shutter_blur.v1", "unexpected shutter-blur manifest schema");
  assert.deepEqual(
    manifest.windows.map((w) => w.id),
    EXPECTED_WINDOWS,
    "expected shutter windows 1-30, 1-120, 1-480",
  );

  const blobs = new Map();
  for (const [name, meta] of Object.entries(manifest.files ?? {})) {
    const buf = readFileSync(join(dir, name));
    assert.equal(buf.length, meta.bytes, `${name} byte length mismatch`);
    assert.equal(sha256Hex(buf), meta.sha256, `${name} SHA-256 mismatch`);
    if (name.endsWith(".json")) {
      const txt = buf.toString("utf8");
      assert.ok(!HOST_PATH_RE.test(txt), `${name} must not contain host paths`);
      assert.ok(!/\balder\b/i.test(txt), `${name} must not contain retired estate name`);
    }
    blobs.set(name, buf);
  }

  // Optionally cross-verify source 3D rig asset SHA-256 hashes against public/court/.
  if (courtDir) {
    for (const [asset, expectedSha] of Object.entries(manifest.rigAssetSha256 ?? {})) {
      const actual = sha256Hex(readFileSync(join(courtDir, asset)));
      assert.equal(actual, expectedSha, `court rig asset ${asset} SHA-256 drift`);
    }
  }

  const receiptsById = {};
  const plateHashes = new Set();
  const windows = manifest.windows.map((w) => {
    const plateBuf = blobs.get(w.plateFile);
    assert.ok(plateBuf && plateBuf[0] === 0xff && plateBuf[1] === 0xd8, `${w.plateFile} missing JPEG header`);
    const receipt = JSON.parse(blobs.get(w.receiptFile).toString("utf8"));
    assert.equal(receipt.windowId, w.id, `${w.receiptFile} windowId mismatch`);
    assert.equal(receipt.plateFile, w.plateFile, `${w.receiptFile} plateFile mismatch`);
    assert.equal(receipt.plateSha256, sha256Hex(plateBuf), `${w.receiptFile} plateSha256 mismatch`);
    assert.ok(!plateHashes.has(receipt.plateSha256), `duplicate shutter plate detected for ${w.id}`);
    plateHashes.add(receipt.plateSha256);

    receiptsById[w.id] = receipt;
    return {
      ...receipt,
      plateUrl: `/watch/shutter-blur/${w.plateFile}`,
      receiptUrl: `/watch/shutter-blur/${w.receiptFile}`,
    };
  });

  verifyShutterPhysics(receiptsById);

  return {
    digest: sha256Hex(manifestBuf).slice(0, 16),
    site: manifest.site,
    camera: manifest.camera,
    releaseInstantSeconds: manifest.releaseInstantSeconds,
    sampleCountPerWindow: manifest.sampleCountPerWindow,
    passParameters: manifest.passParameters,
    stationaryTestPoint: manifest.stationaryTestPoint,
    ballRoi: manifest.ballRoi,
    windows,
    manifestUrl: "/watch/shutter-blur/replay.json",
  };
}
