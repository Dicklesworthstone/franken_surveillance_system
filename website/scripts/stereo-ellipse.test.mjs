import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildEllipsoidState,
  covarianceZUpToYUp,
  decomposeSymmetric3x3,
  determinant3,
  nativeZUpToThreeYUp,
  projectEllipsoid2D,
  threeYUpToNativeZUp,
} from "../lib/watch/stereo-ellipse-math.mjs";
import { readStereoEllipse } from "../lib/watch/stereo-ellipse.mjs";

const BUNDLE = fileURLToPath(new URL("../public/watch/stereo-ellipse", import.meta.url));

test("recovers a known diagonal covariance matrix exactly", () => {
  const diag = [
    [0.09, 0, 0],
    [0, 0.04, 0],
    [0, 0, 0.01],
  ];
  const d = decomposeSymmetric3x3(diag);
  assert.ok(Math.abs(d.eigenvalues[0] - 0.09) < 1e-14);
  assert.ok(Math.abs(d.eigenvalues[1] - 0.04) < 1e-14);
  assert.ok(Math.abs(d.eigenvalues[2] - 0.01) < 1e-14);
  assert.ok(Math.abs(d.semiAxes[0] - 0.3) < 1e-14);
  assert.ok(Math.abs(d.semiAxes[1] - 0.2) < 1e-14);
  assert.ok(Math.abs(d.semiAxes[2] - 0.1) < 1e-14);
  assert.ok(Math.abs(d.determinant - 1) < 1e-14);
  assert.ok(d.residualFrobenius < 1e-15);
  assert.ok(Math.abs(d.conditionNumber - 9) < 1e-12);
  // Principal axes align with X, Y, Z unit vectors.
  assert.ok(Math.abs(Math.abs(d.axes[0][0]) - 1) < 1e-14);
  assert.ok(Math.abs(Math.abs(d.axes[1][1]) - 1) < 1e-14);
  assert.ok(Math.abs(Math.abs(d.axes[2][2]) - 1) < 1e-14);
});

test("preserves axis orientation, right-handedness, and eigenvalues across RH_Z_UP <-> RH_Y_UP", () => {
  // Known diagonal covariance with distinct variances along Z-up X, Y, Z.
  const estDiag = {
    state: "estimated",
    position: [1.5, -2.0, 0.75],
    pixel_noise_covariance: [
      [0.01, 0, 0], // X_z (smallest)
      [0, 0.09, 0], // Y_z (largest) -> maps to -Z in Three.js Y-up
      [0, 0, 0.04], // Z_z (middle)  -> maps to +Y in Three.js Y-up
    ],
  };
  const state = buildEllipsoidState(estDiag, 10);
  assert.equal(state.visible, true);
  assert.deepEqual(state.positionYUp, [1.5, 0.75, 2.0]);
  assert.deepEqual(threeYUpToNativeZUp(state.positionYUp), estDiag.position);
  assert.ok(Math.abs(state.axisOrientationDet - 1) < 1e-14);
  // Largest axis (Y_z) must map onto the Z axis in Y-up ([0, 0, ±1]); middle (Z_z) onto +Y ([0, ±1, 0]).
  assert.ok(Math.abs(Math.abs(state.axesYUp[0][2]) - 1) < 1e-14);
  assert.ok(Math.abs(Math.abs(state.axesYUp[1][1]) - 1) < 1e-14);
  assert.ok(Math.abs(Math.abs(state.axesYUp[2][0]) - 1) < 1e-14);
  assert.ok(Math.abs(state.displayedSemiAxesMetres[0] - 3.0) < 1e-12);

  // Off-diagonal rotated covariance: verify R * C * R^T preserves eigenvalues and right-handed orientation.
  const tilted = [
    [0.0000372, 0.0000064, -0.0000013],
    [0.0000064, 0.0000184, -0.0000030],
    [-0.0000013, -0.0000030, 0.0000140],
  ];
  const dz = decomposeSymmetric3x3(tilted);
  const dy = decomposeSymmetric3x3(covarianceZUpToYUp(tilted));
  for (let i = 0; i < 3; i++) {
    assert.ok(Math.abs(dz.eigenvalues[i] - dy.eigenvalues[i]) < 1e-15);
  }
  const rotatedAxes = dz.axes.map(nativeZUpToThreeYUp);
  assert.ok(Math.abs(determinant3(rotatedAxes[0], rotatedAxes[1], rotatedAxes[2]) - 1) < 1e-14);

  const projXZ = projectEllipsoid2D(state, "xz");
  assert.equal(projXZ.visible, true);
  assert.ok(Math.abs(projXZ.rx - 3.0) < 1e-12);
  assert.ok(Math.abs(projXZ.ry - 1.0) < 1e-12);

  // Verify off-diagonal 2D projection orientation in both "xz" and "xy" planes.
  const rot45Y = {
    state: "estimated",
    position: [0, 0, 0],
    pixel_noise_covariance: [
      [0.05, 0.0, 0.04], // in Z-up: X and Z coupled (+0.04) -> in Y-up: X and Y coupled (+0.04)
      [0.0, 0.01, 0.0],
      [0.04, 0.0, 0.05],
    ],
  };
  const s45 = buildEllipsoidState(rot45Y, 1);
  const projXY = projectEllipsoid2D(s45, "xy");
  assert.ok(Math.abs(projXY.rx - 0.3) < 1e-12, "major semi-axis sqrt(0.09)=0.3");
  assert.ok(Math.abs(projXY.ry - 0.1) < 1e-12, "minor semi-axis sqrt(0.01)=0.1");
  assert.ok(Math.abs(projXY.angleDeg - 45) < 1e-12, "XY major axis angle must be +45 deg in world coords");
});

test("handles isotropic and rank-1 degenerate covariances without NaN", () => {
  const iso = decomposeSymmetric3x3([
    [0.04, 0, 0],
    [0, 0.04, 0],
    [0, 0, 0.04],
  ]);
  assert.ok(Math.abs(iso.determinant - 1) < 1e-14);
  assert.ok(iso.residualFrobenius < 1e-15);
  assert.ok(Math.abs(iso.conditionNumber - 1) < 1e-12);
  assert.ok(iso.axes.flat().every((n) => Number.isFinite(n)));

  const rank1 = decomposeSymmetric3x3([
    [0.09, 0, 0],
    [0, 0, 0],
    [0, 0, 0],
  ]);
  assert.ok(Math.abs(rank1.determinant - 1) < 1e-14);
  assert.ok(rank1.residualFrobenius < 1e-15);
  assert.equal(rank1.conditionNumber, Infinity);
  assert.ok(rank1.axes.flat().every((n) => Number.isFinite(n)));
});

test("hides ellipsoid for missing or unsolved estimates", () => {
  for (const missing of [null, undefined, { state: "unknown" }, { state: "estimated", position: [0, 0, 0] }]) {
    const s = buildEllipsoidState(missing, 25);
    assert.equal(s.visible, false);
    assert.equal(s.reason, "missing_estimate");
    assert.equal(s.nativeEigenvalues, null);
    assert.equal(projectEllipsoid2D(s, "xz").visible, false);
  }
});

test("verifies native bundle, discloses all 9 noise exclusions, and detects tampering", () => {
  const data = readStereoEllipse(BUNDLE);
  assert.equal(data.frames.length, 3);
  assert.equal(data.assumptions.covariance_scope, "conditional_independent_isotropic_pixel_noise_only");
  assert.equal(data.assumptions.covariance_excludes.length, 9);
  assert.equal(data.missingFrame.estimate, null);

  // Tampering a single byte in report-24.json must fail digest verification.
  const tmp = mkdtempSync(join(tmpdir(), "fss-stereo-ellipse-tamper-"));
  try {
    cpSync(BUNDLE, tmp, { recursive: true });
    const target = join(tmp, "report-24.json");
    const orig = readFileSync(target, "utf8");
    writeFileSync(target, orig.replace("0.5", "0.6"));
    assert.throws(() => readStereoEllipse(tmp), /SHA-256 mismatch/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
