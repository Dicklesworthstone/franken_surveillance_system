// Replay verifier for the Juniper House stereo covariance ellipsoid exhibit (fss-juniper-ellipse-bnh91).
// Verifies all pinned native fss-scene-fuse reports, Z-up <-> Y-up orientation, hidden missing estimate,
// and emits structured JSON logs of frame identity, displayed scale, and native eigenvalues.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { readStereoEllipse } from "../lib/watch/stereo-ellipse.mjs";
import { buildEllipsoidState, MAGNIFICATION_SCALES } from "../lib/watch/stereo-ellipse-math.mjs";

const dir =
  process.argv[2] ||
  fileURLToPath(new URL("../public/watch/stereo-ellipse", import.meta.url));
const data = readStereoEllipse(dir);

const replayRecords = [];

for (const frame of data.frames) {
  for (const scale of MAGNIFICATION_SCALES) {
    const state = buildEllipsoidState(frame.estimate, scale.factor);
    assert.equal(state.visible, true);
    assert.ok(Math.abs(state.axisOrientationDet - 1) < 1e-12);
    for (let i = 0; i < 3; i++) {
      assert.ok(
        Math.abs(state.displayedSemiAxesMetres[i] - state.semiAxesMetres[i] * scale.factor) < 1e-12,
      );
    }
    replayRecords.push({
      frameId: frame.id,
      frame: frame.frame,
      reportDigest: frame.reportDigest,
      displayedScale: scale.factor,
      scaleLabel: scale.shortLabel,
      ellipsoidVisible: state.visible,
      nativeEigenvalues: state.nativeEigenvalues,
      semiAxesMm: state.semiAxesMetres.map((m) => Number((m * 1000).toFixed(3))),
      displayedSemiAxesMm: state.displayedSemiAxesMetres.map((m) => Number((m * 1000).toFixed(3))),
      conditionNumber: Number(state.conditionNumber.toFixed(6)),
      axisOrientationDet: Number(state.axisOrientationDet.toFixed(6)),
    });
  }
}

// Verify missing-estimate case hides the ellipsoid at every scale.
for (const scale of MAGNIFICATION_SCALES) {
  const missingState = buildEllipsoidState(data.missingFrame.estimate, scale.factor);
  assert.equal(missingState.visible, false);
  assert.equal(missingState.reason, "missing_estimate");
  replayRecords.push({
    frameId: data.missingFrame.id,
    frame: data.missingFrame.frame,
    reportDigest: data.missingFrame.reportDigest,
    displayedScale: scale.factor,
    scaleLabel: scale.shortLabel,
    ellipsoidVisible: false,
    nativeEigenvalues: null,
    reason: missingState.reason,
  });
}

console.log(
  JSON.stringify(
    {
      schema: "fss.website.stereo_ellipse_replay_check.v1",
      manifestDigest: data.digest,
      assumptionsScope: data.assumptions.covariance_scope,
      excludedSources: data.assumptions.covariance_excludes,
      checksPassed: replayRecords.length,
      records: replayRecords,
    },
    null,
    2,
  ),
);
