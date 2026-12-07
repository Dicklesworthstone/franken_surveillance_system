import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  BALL_RADIUS_METRES,
  MAGNIFICATION_SCALES,
  buildEllipsoidState,
  nativeZUpToThreeYUp,
} from "./stereo-ellipse-math.mjs";

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sha256Pin = (bytes) => "sha256:" + sha256Hex(bytes);

const EXPECTED_EXCLUDES = [
  "camera_pose",
  "intrinsics",
  "clock",
  "pixel_rectangle",
  "correspondence",
  "motion_model",
  "rolling_shutter",
  "shared_failure_modes",
  "map_error",
];

/**
 * Cryptographically read and verify the Juniper House stereo covariance ellipsoid bundle
 * in `public/watch/stereo-ellipse/` (fss-juniper-ellipse-bnh91).
 */
export function readStereoEllipse(directory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.stereo_ellipse.v1");
  assert.equal(manifest.fps, 24);
  assert.equal(manifest.coordinateFrameNative, "RH_Z_UP");
  assert.equal(manifest.coordinateFrameDisplay, "RH_Y_UP");
  assert.deepEqual(manifest.frames, [24, 28, 38]);

  const checked = (name) => {
    const data = read(name);
    assert.ok(Object.hasOwn(manifest.files, name), `Manifest missing digest for ${name}`);
    assert.equal(sha256Pin(data), manifest.files[name], `${name} SHA-256 mismatch`);
    return data;
  };

  const capture = JSON.parse(checked("capture.json"));
  const rig = JSON.parse(checked("rig.json"));
  assert.equal(rig.schema, "fss.scene_camera_rig.v1");
  assert.equal(rig.coordinate_frame, "RH_Z_UP");
  assert.equal(rig.source_scene_digest, manifest.files["capture.json"]);

  let sharedAssumptions = null;
  const frames = [];

  for (const frameNum of manifest.frames) {
    const moment = capture.moments.find((m) => m.frame === frameNum);
    assert.ok(moment, `Missing capture moment for frame ${frameNum}`);

    const queryBytes = checked(`query-${frameNum}.json`);
    const query = JSON.parse(queryBytes);
    assert.equal(query.camera_rig_digest, manifest.files["rig.json"]);

    const reportBytes = checked(`report-${frameNum}.json`);
    const wrapped = JSON.parse(reportBytes);
    const report = wrapped.report;
    assert.equal(report.schema, "fss.scene_fusion_report.v1");
    assert.equal(report.outcome, "complete");
    assert.equal(report.basis.coordinate_frame, "RH_Z_UP");
    assert.equal(report.basis.camera_rig_digest, manifest.files["rig.json"]);
    assert.equal(report.basis.observations_digest, manifest.files[`query-${frameNum}.json`]);

    assert.equal(
      report.assumptions.covariance_scope,
      "conditional_independent_isotropic_pixel_noise_only",
    );
    assert.deepEqual(report.assumptions.covariance_excludes, EXPECTED_EXCLUDES);
    if (!sharedAssumptions) {
      sharedAssumptions = report.assumptions;
    } else {
      assert.deepEqual(report.assumptions, sharedAssumptions);
    }

    const hyp = report.hypotheses[0];
    assert.equal(hyp.outcome, "solved");
    assert.equal(hyp.knowledge, "estimated");
    assert.equal(hyp.estimate.covariance_coordinates, "x_y_z_in_source_world_units");
    for (const obs of hyp.observations) {
      assert.equal(obs.sigma_pixels, 0.5);
    }

    // Verify source frame images are pinned and match observation source_digest.
    for (const [idx, camId] of ["garden", "patio"].entries()) {
      const pngName = `${camId}-${frameNum}.png`;
      checked(pngName);
      assert.equal(hyp.observations[idx].source_digest, manifest.files[pngName]);
      assert.deepEqual(hyp.observations[idx].pixel_min, moment.marks[camId]);
    }

    // Verify Z-up -> Y-up coordinate & covariance conversion and condition number parity.
    const ellReal = buildEllipsoidState(hyp.estimate, 1);
    assert.equal(ellReal.visible, true);
    assert.ok(ellReal.residualFrobenius < 1e-14, "Jacobi reconstruction residual too large");
    assert.ok(Math.abs(ellReal.axisOrientationDet - 1) < 1e-12, "Y-up orientation det != +1");
    const posY = nativeZUpToThreeYUp(hyp.estimate.position);
    assert.ok(
      Math.hypot(posY[0] - moment.point[0], posY[1] - moment.point[1], posY[2] - moment.point[2]) < 1e-8,
      `Frame ${frameNum} Z-up -> Y-up ball position mismatch`,
    );
    assert.ok(
      Math.abs(ellReal.conditionNumber - hyp.estimate.condition_number) < 1e-6,
      `Frame ${frameNum} condition number mismatch`,
    );

    frames.push({
      id: `frame-${frameNum}`,
      frame: frameNum,
      label: moment.label,
      timeSeconds: Number((frameNum / manifest.fps).toFixed(4)),
      referenceTimeNs: report.reference_time_ns,
      reportFile: `report-${frameNum}.json`,
      queryFile: `query-${frameNum}.json`,
      reportDigest: wrapped.report_digest,
      reportFileSha256: manifest.files[`report-${frameNum}.json`],
      queryFileSha256: manifest.files[`query-${frameNum}.json`],
      marks: moment.marks,
      sigmaPixels: hyp.observations[0].sigma_pixels,
      maxRayAngleRadians: hyp.estimate.max_ray_angle_radians,
      maxRayAngleDegrees: (hyp.estimate.max_ray_angle_radians * 180) / Math.PI,
      rmsReprojectionPixels: hyp.estimate.rms_reprojection_pixels,
      conditionNumber: hyp.estimate.condition_number,
      estimate: hyp.estimate,
      nativeEigenvalues: ellReal.nativeEigenvalues,
      semiAxesMetres: ellReal.semiAxesMetres,
      anisotropyRatio: ellReal.anisotropyRatio,
      axisOrientationDet: ellReal.axisOrientationDet,
      images: {
        garden: `garden-${frameNum}.png`,
        patio: `patio-${frameNum}.png`,
      },
    });
  }

  // Verify the single-camera missing-estimate fixture hides the ellipsoid cleanly.
  const missingBytes = checked("missing-estimate.json");
  const missingDoc = JSON.parse(missingBytes);
  assert.equal(missingDoc.schema, "fss.website.stereo_missing_estimate.v1");
  assert.equal(missingDoc.frame, 24);
  assert.equal(missingDoc.outcome, "refused");
  assert.equal(missingDoc.knowledge, "unknown");
  assert.equal(missingDoc.estimate, null);
  assert.equal(missingDoc.derivedFromQuery, "query-24.json");
  assert.equal(missingDoc.derivedFromQuerySha256, manifest.files["query-24.json"]);
  assert.deepEqual(missingDoc.assumptions, sharedAssumptions);
  const missingState = buildEllipsoidState(missingDoc.estimate, 25);
  assert.equal(missingState.visible, false);
  assert.equal(missingState.reason, "missing_estimate");

  return {
    schema: manifest.schema,
    digest: sha256Hex(manifestBytes),
    fps: manifest.fps,
    imageSize: capture.imageSize,
    ballRadiusMetres: BALL_RADIUS_METRES,
    scales: MAGNIFICATION_SCALES,
    cameras: capture.cameras,
    assumptions: sharedAssumptions,
    frames,
    missingFrame: {
      id: "missing-single-view",
      frame: missingDoc.frame,
      label: "Single view (missing estimate)",
      timeSeconds: Number((missingDoc.frame / manifest.fps).toFixed(4)),
      referenceTimeNs: missingDoc.reference_time_ns,
      reportFile: "missing-estimate.json",
      queryFile: "query-24.json",
      reportDigest: manifest.files["missing-estimate.json"],
      reportFileSha256: manifest.files["missing-estimate.json"],
      queryFileSha256: manifest.files["query-24.json"],
      marks: { garden: missingDoc.retainedObservation.pixel_min, patio: null },
      sigmaPixels: missingDoc.retainedObservation.sigma_pixels,
      maxRayAngleRadians: null,
      maxRayAngleDegrees: null,
      rmsReprojectionPixels: null,
      conditionNumber: null,
      estimate: null,
      nativeEigenvalues: null,
      semiAxesMetres: null,
      anisotropyRatio: null,
      axisOrientationDet: null,
      refusalReason: missingDoc.reason,
      images: {
        garden: "garden-24.png",
        patio: null,
      },
    },
  };
}
