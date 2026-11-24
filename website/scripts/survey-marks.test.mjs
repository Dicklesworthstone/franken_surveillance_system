import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readSurveyMarks } from "../lib/watch/survey-marks.mjs";
import {
  computeTwinViewBox,
  evaluateMarkUnderGeneration,
  mapPlanToTwinUV,
  planToWorldZUp,
  worldZUpToPlan,
} from "../lib/watch/survey-marks-math.mjs";

const BUNDLE_DIR = fileURLToPath(new URL("../public/watch/survey-marks", import.meta.url));

test("survey-marks bundle passes full cryptographic and geometric verification", () => {
  const replay = readSurveyMarks(BUNDLE_DIR);
  assert.ok(replay.marks.length >= 4, "expected 4 authored fixture marks");
  assert.match(replay.digest, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(
    replay.generations.baseline.calibrationDigest,
    replay.generations.perturbed.calibrationDigest,
  );
  assert.equal(replay.generations.baseline.cameras.entry.invalidated_by.extrinsics_generation, 1);
  assert.equal(replay.generations.perturbed.cameras.entry.invalidated_by.extrinsics_generation, 2);

  for (const mark of replay.marks) {
    assert.ok(mark.baseline.twoViewGround.residualM < 0.001, `${mark.id} baseline < 1 mm`);
    assert.ok(mark.perturbed.twoViewGround.residualM > 0.25, `${mark.id} perturbed > 250 mm`);
    assert.ok(mark.perturbed.entryGround.residualM > 0.5, `${mark.id} entry ray > 500 mm`);
    assert.ok(mark.perturbed.porchGround.residualM < 0.001, `${mark.id} porch ray stays < 1 mm`);
    assert.ok(mark.perturbed.reprojection.entry.residualPx > 30, `${mark.id} entry reproj > 30 px`);

    // Independently verify math helpers produce exact match.
    const checkBase = evaluateMarkUnderGeneration(mark, replay.generations.baseline.cameras);
    assert.ok(Math.abs(checkBase.twoViewGround.residualM - mark.baseline.twoViewGround.residualM) < 1e-12);
    const checkPert = evaluateMarkUnderGeneration(mark, replay.generations.perturbed.cameras);
    assert.ok(Math.abs(checkPert.twoViewGround.residualM - mark.perturbed.twoViewGround.residualM) < 1e-12);
  }

  // Plan <-> Z-up roundtrip & twin viewBox sanity.
  const world = planToWorldZUp(-0.8, 8.1, 0);
  assert.deepEqual(world, [-0.8, -8.1, 0]);
  assert.deepEqual(worldZUpToPlan(world), { x: -0.8, z: 8.1, height: 0 });
  const uv = mapPlanToTwinUV(replay.twinView, -0.8, 8.1, 0);
  assert.ok(uv.u > 0.5 && uv.u < 0.8 && uv.v > 0.5 && uv.v < 0.7);
  const vb = computeTwinViewBox(replay.twinView, replay.twinView.focusBounds);
  assert.ok(vb.width > 100 && vb.height > 80 && vb.pxPerMetreX > 15);
});

test("1-byte tampering on any retained calibration or survey artifact fails SHA-256 verification", () => {
  const targets = [
    "baseline.fsscal",
    "perturbed.fsscal",
    "baseline-calibration.json",
    "perturbed-calibration.json",
    "twin.fsstwin",
    "atlas.fsatlas",
    "survey-marks.json",
  ];
  for (const name of targets) {
    const dir = mkdtempSync(join(tmpdir(), "fss-survey-marks-tamper-"));
    try {
      cpSync(BUNDLE_DIR, dir, { recursive: true });
      const target = join(dir, name);
      const buf = Buffer.from(readFileSync(target));
      buf[buf.length - 1] ^= 0x01;
      writeFileSync(target, buf);
      assert.throws(() => readSurveyMarks(dir), /SHA-256 mismatch/, `tampered ${name} must fail`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("fewer than three fixture points is rejected even with re-sealed manifest", () => {
  const dir = mkdtempSync(join(tmpdir(), "fss-survey-marks-min3-"));
  try {
    cpSync(BUNDLE_DIR, dir, { recursive: true });
    const dataPath = join(dir, "survey-marks.json");
    const data = JSON.parse(readFileSync(dataPath, "utf8"));
    data.marks = data.marks.slice(0, 2);
    const updatedBytes = Buffer.from(JSON.stringify(data, null, 2) + "\n");
    writeFileSync(dataPath, updatedBytes);

    const manifestPath = join(dir, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["survey-marks.json"] =
      "sha256:" + createHash("sha256").update(updatedBytes).digest("hex");
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readSurveyMarks(dir), /at least three fixture marks required/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
