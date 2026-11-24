import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readShutterBlur, verifyShutterPhysics } from "../lib/watch/shutter-blur.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const dir = join(web, "public/watch/shutter-blur");
const courtDir = join(web, "public/court");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function withTempCopy(fn) {
  const scratch = mkdtempSync(join(tmpdir(), "fss-shutter-blur-test-"));
  try {
    cpSync(dir, scratch, { recursive: true });
    return fn(scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

test("shutter-blur verifies linear-light sample timing/weights, stationary stability, and physical blur match", () => {
  const replay = readShutterBlur(dir, courtDir);
  assert.equal(replay.windows.length, 3);
  const [w30, w120, w480] = replay.windows;
  assert.equal(w30.label, "1/30 s");
  assert.equal(w120.label, "1/120 s");
  assert.equal(w480.label, "1/480 s");
  for (const w of replay.windows) {
    assert.equal(w.stationaryTestPoint.footprintShiftPx, 0);
    assert.equal(w.stationaryTestPoint.brightPixelDeltaVsT0, 0);
    assert.ok(w.measuredBlur.directionErrorDeg <= 8.0);
    assert.ok(w.measuredBlur.extentDifferencePx <= 4.0);
  }
  assert.ok(
    w30.measuredBlur.centroidShiftBlurExtentPx > w120.measuredBlur.centroidShiftBlurExtentPx &&
      w120.measuredBlur.centroidShiftBlurExtentPx > w480.measuredBlur.centroidShiftBlurExtentPx,
  );
});

test("verifyShutterPhysics refuses shifted stationary test point or invalid sample weight sum", () => {
  const replay = readShutterBlur(dir);
  const byId = Object.fromEntries(replay.windows.map((w) => [w.windowId, structuredClone(w)]));

  const shifted = structuredClone(byId);
  shifted["1-30"].stationaryTestPoint.footprintShiftPx = 2.4;
  assert.throws(() => verifyShutterPhysics(shifted), /stationary test point shifted/);

  const badWeights = structuredClone(byId);
  badWeights["1-120"].sampleWeights[0] = 0.5;
  assert.throws(() => verifyShutterPhysics(badWeights), /sample weights must sum to 1\.0/);
});

test("shutter-blur verifier rejects duplicating 1/480 plate into 1/30 slot even with forged hashes", () => {
  withTempCopy((root) => {
    const sharpBuf = readFileSync(join(root, "shutter-1-480.jpg"));
    writeFileSync(join(root, "shutter-1-30.jpg"), sharpBuf);

    const recPath = join(root, "shutter-1-30.json");
    const rec = JSON.parse(readFileSync(recPath, "utf8"));
    rec.plateSha256 = sha256Hex(sharpBuf);
    rec.plateBytes = sharpBuf.length;
    const recBuf = Buffer.from(JSON.stringify(rec, null, 2) + "\n");
    writeFileSync(recPath, recBuf);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["shutter-1-30.jpg"] = { sha256: sha256Hex(sharpBuf), bytes: sharpBuf.length };
    manifest.files["shutter-1-30.json"] = { sha256: sha256Hex(recBuf), bytes: recBuf.length };
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readShutterBlur(root), /duplicate shutter plate detected/);
  });
});

test("shutter-blur verifier rejects blur direction mismatch vs projected physical path even with forged manifest", () => {
  withTempCopy((root) => {
    const recPath = join(root, "shutter-1-30.json");
    const rec = JSON.parse(readFileSync(recPath, "utf8"));
    rec.measuredBlur.measuredBlurDirectionDeg = -45.0;
    rec.measuredBlur.directionErrorDeg = 66.2;
    const recBuf = Buffer.from(JSON.stringify(rec, null, 2) + "\n");
    writeFileSync(recPath, recBuf);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["shutter-1-30.json"] = { sha256: sha256Hex(recBuf), bytes: recBuf.length };
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readShutterBlur(root), /measured blur direction.*diverged/);
  });
});
