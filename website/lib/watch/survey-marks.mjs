// Cryptographic & geometric verifier/loader for the Juniper House survey-marks calibration exhibit.
// Reads `public/watch/survey-marks/replay.json`, checks every pinned SHA-256 digest, verifies both
// retained native `FSSCAL01` calibration generations (baseline gen 1 and perturbed gen 2), and
// independently recomputes every ground and pixel residual against the reference projection.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { evaluateMarkUnderGeneration } from "./survey-marks-math.mjs";

const sha256Pin = (bytes) => "sha256:" + createHash("sha256").update(bytes).digest("hex");
const HOST_PATH_RE = /(\/data\/|\/home\/|\/tmp\/|\/Users\/)/;

function assertClose(actual, expected, tol, label) {
  assert.ok(
    Number.isFinite(actual) && Number.isFinite(expected) && Math.abs(actual - expected) <= tol,
    `${label}: expected ${expected} +/- ${tol}, got ${actual}`,
  );
}

function camerasById(report) {
  const map = {};
  for (const cam of report.cameras) {
    map[cam.camera] = cam;
  }
  return map;
}

export function readSurveyMarks(dir) {
  const manifestPath = join(dir, "replay.json");
  const manifestRaw = readFileSync(manifestPath);
  const manifestText = manifestRaw.toString("utf8");
  assert.doesNotMatch(manifestText, HOST_PATH_RE, "replay.json must not leak host filesystem paths");
  const manifest = JSON.parse(manifestText);

  assert.equal(manifest.schema, "fss.website.survey_marks.v1", "survey-marks manifest schema");
  assert.equal(manifest.worldFrame, "RH_Z_UP", "survey-marks native world frame");

  const requiredFiles = [
    "twin.fsstwin",
    "atlas.fsatlas",
    "porch-baseline.obs",
    "entry-baseline.obs",
    "porch-perturbed.obs",
    "entry-perturbed.obs",
    "baseline.fsscal",
    "baseline-calibration.json",
    "perturbed.fsscal",
    "perturbed-calibration.json",
    "survey-marks.json",
  ];
  for (const name of requiredFiles) {
    assert.ok(name in manifest.files, `replay.json missing pinned file ${name}`);
  }

  // Verify SHA-256 of EVERY pinned file in the bundle.
  const fileBytes = {};
  for (const [name, expectedSha] of Object.entries(manifest.files)) {
    assert.match(expectedSha, /^sha256:[0-9a-f]{64}$/, `invalid digest syntax for ${name}`);
    const bytes = readFileSync(join(dir, name));
    assert.equal(sha256Pin(bytes), expectedSha, `SHA-256 mismatch for ${name}`);
    if (name.endsWith(".json") || name.endsWith(".obs") || name.endsWith(".txt")) {
      assert.doesNotMatch(bytes.toString("utf8"), HOST_PATH_RE, `${name} must not leak host filesystem paths`);
    }
    fileBytes[name] = bytes;
  }

  // Verify binary magic headers for FSSTWIN1, FSATLAS1, and both retained FSSCAL01 generations.
  assert.equal(fileBytes["twin.fsstwin"].subarray(0, 8).toString("ascii"), "FSSTWIN1", "twin magic");
  assert.equal(fileBytes["atlas.fsatlas"].subarray(0, 8).toString("ascii"), "FSATLAS1", "atlas magic");
  assert.equal(fileBytes["baseline.fsscal"].subarray(0, 8).toString("ascii"), "FSSCAL01", "baseline FSSCAL01 magic");
  assert.equal(fileBytes["perturbed.fsscal"].subarray(0, 8).toString("ascii"), "FSSCAL01", "perturbed FSSCAL01 magic");
  assert.notEqual(
    manifest.files["baseline.fsscal"],
    manifest.files["perturbed.fsscal"],
    "baseline and perturbed calibration files must be distinct retained generations",
  );

  const baselineReport = JSON.parse(fileBytes["baseline-calibration.json"].toString("utf8"));
  const perturbedReport = JSON.parse(fileBytes["perturbed-calibration.json"].toString("utf8"));
  const data = JSON.parse(fileBytes["survey-marks.json"].toString("utf8"));

  assert.equal(data.schema, "fss.website.survey_marks_data.v1", "survey-marks data schema");
  assert.equal(baselineReport.format, "fss.site_calibration.v1", "baseline native calibration format");
  assert.equal(perturbedReport.format, "fss.site_calibration.v1", "perturbed native calibration format");
  assert.equal(baselineReport.twin_package_digest, manifest.files["twin.fsstwin"], "baseline twin digest");
  assert.equal(perturbedReport.twin_package_digest, manifest.files["twin.fsstwin"], "perturbed twin digest");
  assert.equal(baselineReport.atlas_package_digest, manifest.files["atlas.fsatlas"], "baseline atlas digest");
  assert.equal(perturbedReport.atlas_package_digest, manifest.files["atlas.fsatlas"], "perturbed atlas digest");
  assert.equal(baselineReport.calibration_digest, manifest.baselineCalibrationDigest, "baseline digest pin");
  assert.equal(perturbedReport.calibration_digest, manifest.perturbedCalibrationDigest, "perturbed digest pin");
  assert.notEqual(
    baselineReport.calibration_digest,
    perturbedReport.calibration_digest,
    "baseline and perturbed calibration digests must differ",
  );

  // Verify immutable camera generation invalidators: baseline entry=1, perturbed entry=2.
  const baseCams = camerasById(baselineReport);
  const pertCams = camerasById(perturbedReport);
  assert.ok(baseCams.porch && baseCams.entry, "baseline must contain porch and entry");
  assert.ok(pertCams.porch && pertCams.entry, "perturbed must contain porch and entry");
  assert.equal(baseCams.porch.invalidated_by.extrinsics_generation, 1);
  assert.equal(baseCams.entry.invalidated_by.extrinsics_generation, 1);
  assert.equal(pertCams.porch.invalidated_by.extrinsics_generation, 1);
  assert.equal(pertCams.entry.invalidated_by.extrinsics_generation, 2);

  // Acceptance requirement: at least three known fixture points.
  assert.ok(Array.isArray(data.marks) && data.marks.length >= 3, "at least three fixture marks required");

  // Independently recompute every single mark's baseline & perturbed residual against reference projection.
  const verifiedMarks = data.marks.map((mark) => {
    const baseEval = evaluateMarkUnderGeneration(mark, baseCams);
    const pertEval = evaluateMarkUnderGeneration(mark, pertCams);

    assertClose(baseEval.twoViewGround.residualM, mark.baseline.twoViewGround.residualM, 1e-9, `${mark.id} baseline twoView`);
    assertClose(baseEval.porchGround.residualM, mark.baseline.porchGround.residualM, 1e-9, `${mark.id} baseline porch`);
    assertClose(baseEval.entryGround.residualM, mark.baseline.entryGround.residualM, 1e-9, `${mark.id} baseline entry`);
    assertClose(baseEval.reprojection.entry.residualPx, mark.baseline.reprojection.entry.residualPx, 1e-6, `${mark.id} baseline reproj`);

    assertClose(pertEval.twoViewGround.residualM, mark.perturbed.twoViewGround.residualM, 1e-9, `${mark.id} perturbed twoView`);
    assertClose(pertEval.porchGround.residualM, mark.perturbed.porchGround.residualM, 1e-9, `${mark.id} perturbed porch`);
    assertClose(pertEval.entryGround.residualM, mark.perturbed.entryGround.residualM, 1e-9, `${mark.id} perturbed entry`);
    assertClose(pertEval.triangulation3D.raySeparationM, mark.perturbed.triangulation3D.raySeparationM, 1e-9, `${mark.id} perturbed raySep`);
    assertClose(pertEval.reprojection.entry.residualPx, mark.perturbed.reprojection.entry.residualPx, 1e-6, `${mark.id} perturbed reproj`);

    // Baseline must align to sub-millimetre accuracy; perturbed must show clear measurable drift.
    assert.ok(baseEval.twoViewGround.residualM < 0.001, `${mark.id} baseline residual must be < 1 mm`);
    assert.ok(baseEval.entryGround.residualM < 0.001, `${mark.id} baseline entry residual must be < 1 mm`);
    assert.ok(pertEval.porchGround.residualM < 0.001, `${mark.id} perturbed porch ray stays anchored (< 1 mm)`);
    assert.ok(pertEval.entryGround.residualM > 0.4, `${mark.id} perturbed entry residual must exceed 400 mm`);
    assert.ok(
      pertEval.twoViewGround.residualM > baseEval.twoViewGround.residualM + 0.2,
      `${mark.id} perturbed two-view residual must clearly exceed baseline`,
    );

    return {
      ...mark,
      baseline: baseEval,
      perturbed: pertEval,
    };
  });

  const digest = sha256Pin(manifestRaw);

  return {
    digest,
    worldFrame: manifest.worldFrame,
    twinPackageDigest: manifest.twinPackageDigest,
    atlasPackageDigest: manifest.atlasPackageDigest,
    cameras: data.cameras,
    twinView: data.twinView,
    perturbation: data.perturbation,
    generations: {
      baseline: {
        ...data.generations.baseline,
        fileSha256: manifest.files["baseline.fsscal"],
        reportSha256: manifest.files["baseline-calibration.json"],
        jointSolve: baselineReport.joint_solve,
        cameras: baseCams,
        nonClaims: baselineReport.non_claims,
      },
      perturbed: {
        ...data.generations.perturbed,
        fileSha256: manifest.files["perturbed.fsscal"],
        reportSha256: manifest.files["perturbed-calibration.json"],
        jointSolve: perturbedReport.joint_solve,
        cameras: pertCams,
        nonClaims: perturbedReport.non_claims,
      },
    },
    marks: verifiedMarks,
    files: manifest.files,
  };
}
