// Pure math and coordinate-frame conversion for 3D pixel-noise covariance ellipsoids
// (fss-juniper-ellipse-bnh91). Zero Node or DOM imports so browser rendering and Node
// verification execute the exact same eigendecomposition and RH_Z_UP <-> RH_Y_UP basis.

export const BALL_RADIUS_METRES = 0.12;

export const MAGNIFICATION_SCALES = [
  {
    id: "real",
    factor: 1,
    shortLabel: "Real size (1×)",
    hudLabel: "1× REAL SIZE (1σ)",
    description: "True 1σ pixel-noise scale in metres (tiny inside the 24 cm basketball).",
  },
  {
    id: "magnified",
    factor: 25,
    shortLabel: "25× magnified",
    hudLabel: "25× MAGNIFIED (1σ × 25, VISUAL EXAGGERATION)",
    description: "Explicit 25× linear magnification of the 1σ ellipsoid so unequal axis constraints are legible around the ball.",
  },
];

/**
 * Exact orthogonal rotation R from native fss-scene-fuse RH_Z_UP to Three.js RH_Y_UP:
 *   [x_y, y_y, z_y] = [x_z, z_z, -y_z], det(R) = +1.
 * Matches the inverse of website/scripts/stereo-evidence.py native_xyz([x, y, z]) = [x, -z, y].
 */
export function nativeZUpToThreeYUp([x, y, z]) {
  return [x, z, -y];
}

/** Exact inverse rotation R^T from Three.js RH_Y_UP to native fss-scene-fuse RH_Z_UP. */
export function threeYUpToNativeZUp([x, y, z]) {
  return [x, -z, y];
}

/**
 * Transform a 3x3 covariance matrix from native RH_Z_UP to Three.js RH_Y_UP via R * C * R^T.
 * Preserves symmetry, positive semi-definiteness, eigenvalues, and right-handed orientation.
 */
export function covarianceZUpToYUp(c) {
  return [
    [c[0][0], c[0][2], -c[0][1]],
    [c[2][0], c[2][2], -c[2][1]],
    [-c[1][0], -c[1][2], c[1][1]],
  ];
}

const dot3 = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross3 = (a, b) => [
  a[1] * b[2] - a[2] * b[1],
  a[2] * b[0] - a[0] * b[2],
  a[0] * b[1] - a[1] * b[0],
];
const norm3 = (a) => Math.hypot(a[0], a[1], a[2]);
const scale3 = (a, s) => [a[0] * s, a[1] * s, a[2] * s];

export function determinant3(v1, v2, v3) {
  return dot3(v1, cross3(v2, v3));
}

function canonicalSign(v) {
  const n = norm3(v);
  if (n === 0) return [1, 0, 0];
  const u = scale3(v, 1 / n);
  let pivot = 0;
  if (Math.abs(u[1]) > Math.abs(u[pivot])) pivot = 1;
  if (Math.abs(u[2]) > Math.abs(u[pivot])) pivot = 2;
  return u[pivot] < 0 ? scale3(u, -1) : u;
}

function orthogonalUnit(u) {
  const ax = Math.abs(u[0]);
  const ay = Math.abs(u[1]);
  const az = Math.abs(u[2]);
  const ref = ax <= ay && ax <= az ? [1, 0, 0] : ay <= az ? [0, 1, 0] : [0, 0, 1];
  return canonicalSign(cross3(u, ref));
}

/**
 * Deterministic cyclic Jacobi eigendecomposition for a symmetric positive semi-definite 3x3 matrix.
 * Returns eigenpairs sorted descending (lambda_1 >= lambda_2 >= lambda_3 >= 0) with a right-handed
 * orthonormal eigenvector basis (det([v1, v2, v3]) === +1).
 */
export function decomposeSymmetric3x3(matrix) {
  if (
    !Array.isArray(matrix) ||
    matrix.length !== 3 ||
    matrix.some((row) => !Array.isArray(row) || row.length !== 3 || row.some((v) => !Number.isFinite(v)))
  ) {
    throw new Error("Covariance must be a finite 3x3 matrix");
  }
  const a = matrix.map((row) => [...row]);
  for (let i = 0; i < 3; i++) {
    for (let j = i + 1; j < 3; j++) {
      if (Math.abs(a[i][j] - a[j][i]) > 1e-11) {
        throw new Error(`Covariance matrix is asymmetric at (${i},${j})`);
      }
      const avg = 0.5 * (a[i][j] + a[j][i]);
      a[i][j] = avg;
      a[j][i] = avg;
    }
  }

  // Eigenvector columns start as identity.
  const v = [
    [1, 0, 0],
    [0, 1, 0],
    [0, 0, 1],
  ];

  const pairs = [
    [0, 1],
    [0, 2],
    [1, 2],
  ];
  for (let sweep = 0; sweep < 64; sweep++) {
    let maxOff = 0;
    for (const [p, q] of pairs) {
      maxOff = Math.max(maxOff, Math.abs(a[p][q]));
    }
    if (maxOff <= 1e-18) break;

    for (const [p, q] of pairs) {
      const apq = a[p][q];
      if (Math.abs(apq) <= 1e-18) continue;
      const app = a[p][p];
      const aqq = a[q][q];
      const tau = (aqq - app) / (2 * apq);
      const t =
        tau >= 0
          ? 1 / (tau + Math.sqrt(1 + tau * tau))
          : -1 / (-tau + Math.sqrt(1 + tau * tau));
      const c = 1 / Math.sqrt(1 + t * t);
      const s = t * c;

      a[p][p] = app - t * apq;
      a[q][q] = aqq + t * apq;
      a[p][q] = 0;
      a[q][p] = 0;

      for (let r = 0; r < 3; r++) {
        if (r === p || r === q) continue;
        const arp = a[r][p];
        const arq = a[r][q];
        a[r][p] = c * arp - s * arq;
        a[p][r] = a[r][p];
        a[r][q] = s * arp + c * arq;
        a[q][r] = a[r][q];
      }
      for (let r = 0; r < 3; r++) {
        const vrp = v[r][p];
        const vrq = v[r][q];
        v[r][p] = c * vrp - s * vrq;
        v[r][q] = s * vrp + c * vrq;
      }
    }
  }

  const rawPairs = [0, 1, 2].map((idx) => {
    let lambda = a[idx][idx];
    if (lambda < -1e-13) {
      throw new Error(`Covariance matrix has negative eigenvalue ${lambda}`);
    }
    if (lambda < 0) lambda = 0;
    return {
      lambda,
      vec: canonicalSign([v[0][idx], v[1][idx], v[2][idx]]),
    };
  });
  rawPairs.sort((x, y) => y.lambda - x.lambda);

  // Gram-Schmidt polish + enforce right-handed frame det([v1, v2, v3]) = +1.
  // Explicitly guard degenerate/isotropic inputs so v2 is strictly orthogonal to v1 and v3 is never NaN.
  const v1 = canonicalSign(rawPairs[0].vec);
  const v2Raw = [
    rawPairs[1].vec[0] - dot3(rawPairs[1].vec, v1) * v1[0],
    rawPairs[1].vec[1] - dot3(rawPairs[1].vec, v1) * v1[1],
    rawPairs[1].vec[2] - dot3(rawPairs[1].vec, v1) * v1[2],
  ];
  const v2 = norm3(v2Raw) > 1e-12 ? canonicalSign(v2Raw) : orthogonalUnit(v1);
  const v3Cross = cross3(v1, v2);
  const v3Norm = norm3(v3Cross);
  const v3 = v3Norm > 1e-12 ? scale3(v3Cross, 1 / v3Norm) : orthogonalUnit(v1);

  const eigenvalues = [rawPairs[0].lambda, rawPairs[1].lambda, rawPairs[2].lambda];
  const semiAxes = eigenvalues.map((l) => Math.sqrt(l));
  const axes = [v1, v2, v3];
  const det = determinant3(v1, v2, v3);

  // Measure Frobenius reconstruction residual ||V * Lambda * V^T - matrix||_F.
  let sumSq = 0;
  for (let i = 0; i < 3; i++) {
    for (let j = 0; j < 3; j++) {
      const recon =
        eigenvalues[0] * axes[0][i] * axes[0][j] +
        eigenvalues[1] * axes[1][i] * axes[1][j] +
        eigenvalues[2] * axes[2][i] * axes[2][j];
      const diff = recon - matrix[i][j];
      sumSq += diff * diff;
    }
  }

  return {
    eigenvalues,
    semiAxes,
    axes,
    determinant: det,
    residualFrobenius: Math.sqrt(sumSq),
    conditionNumber: eigenvalues[2] > 0 ? eigenvalues[0] / eigenvalues[2] : Infinity,
    anisotropyRatio: semiAxes[2] > 0 ? semiAxes[0] / semiAxes[2] : Infinity,
  };
}

/**
 * Build display-ready 3D ellipsoid state from a native fss-scene-fuse estimate.
 * Returns { visible: false, reason: "missing_estimate" } whenever the estimate is absent
 * or unsolved so the viewer never displays a fabricated or stale ellipsoid.
 */
export function buildEllipsoidState(estimate, scaleFactor = 1) {
  if (!Number.isFinite(scaleFactor) || scaleFactor <= 0) {
    throw new Error(`Invalid scale factor: ${scaleFactor}`);
  }
  if (
    !estimate ||
    estimate.state !== "estimated" ||
    !Array.isArray(estimate.position) ||
    estimate.position.length !== 3 ||
    !Array.isArray(estimate.pixel_noise_covariance)
  ) {
    return {
      visible: false,
      reason: "missing_estimate",
      scaleFactor,
      positionZUp: null,
      positionYUp: null,
      nativeEigenvalues: null,
      semiAxesMetres: null,
      displayedSemiAxesMetres: null,
      axesZUp: null,
      axesYUp: null,
      axisOrientationDet: null,
      conditionNumber: null,
      anisotropyRatio: null,
      residualFrobenius: null,
      covZUp: null,
      covYUp: null,
    };
  }

  const covZUp = estimate.pixel_noise_covariance;
  const covYUp = covarianceZUpToYUp(covZUp);
  const zDecomp = decomposeSymmetric3x3(covZUp);
  const yDecompCheck = decomposeSymmetric3x3(covYUp);

  // Eigenvalues must remain invariant under orthogonal RH_Z_UP -> RH_Y_UP rotation.
  for (let i = 0; i < 3; i++) {
    if (Math.abs(zDecomp.eigenvalues[i] - yDecompCheck.eigenvalues[i]) > 1e-13) {
      throw new Error("Eigenvalue invariance broken across Z-up to Y-up conversion");
    }
  }

  // Transform eigenvectors directly via R so axis ordering and orientation stay locked to native Z-up.
  const axesYUp = zDecomp.axes.map(nativeZUpToThreeYUp);
  const detYUp = determinant3(axesYUp[0], axesYUp[1], axesYUp[2]);
  if (Math.abs(detYUp - 1) > 1e-9) {
    throw new Error(`Y-up eigenvector frame lost right-handed orientation: det=${detYUp}`);
  }

  // Verify each rotated eigenvector satisfies covYUp * v = lambda * v.
  for (let k = 0; k < 3; k++) {
    const v = axesYUp[k];
    const lam = zDecomp.eigenvalues[k];
    for (let r = 0; r < 3; r++) {
      const lhs = covYUp[r][0] * v[0] + covYUp[r][1] * v[1] + covYUp[r][2] * v[2];
      const rhs = lam * v[r];
      if (Math.abs(lhs - rhs) > 1e-12) {
        throw new Error(`Rotated eigenvector ${k} failed eigen-equation in Y-up frame`);
      }
    }
  }

  const positionZUp = [...estimate.position];
  const positionYUp = nativeZUpToThreeYUp(positionZUp);
  const displayedSemiAxesMetres = zDecomp.semiAxes.map((s) => s * scaleFactor);

  return {
    visible: true,
    reason: null,
    scaleFactor,
    positionZUp,
    positionYUp,
    nativeEigenvalues: zDecomp.eigenvalues,
    semiAxesMetres: zDecomp.semiAxes,
    displayedSemiAxesMetres,
    axesZUp: zDecomp.axes,
    axesYUp,
    axisOrientationDet: detYUp,
    conditionNumber: zDecomp.conditionNumber,
    anisotropyRatio: zDecomp.anisotropyRatio,
    residualFrobenius: zDecomp.residualFrobenius,
    covZUp,
    covYUp,
  };
}

/**
 * Exact 2D marginal covariance ellipse in a Three.js Y-up coordinate plane ("xz" top-down or "xy" elevation).
 */
export function projectEllipsoid2D(ellipsoid, plane = "xz") {
  if (!ellipsoid?.visible || !ellipsoid.covYUp) {
    return { visible: false };
  }
  const [i, j] = plane === "xy" ? [0, 1] : [0, 2];
  const a = ellipsoid.covYUp[i][i];
  const b = ellipsoid.covYUp[i][j];
  const d = ellipsoid.covYUp[j][j];
  const trace = a + d;
  const diff = a - d;
  const disc = Math.sqrt(diff * diff + 4 * b * b);
  const l1 = Math.max(0, 0.5 * (trace + disc));
  const l2 = Math.max(0, 0.5 * (trace - disc));
  const angleRad = 0.5 * Math.atan2(2 * b, diff);
  return {
    visible: true,
    center: [ellipsoid.positionYUp[i], ellipsoid.positionYUp[j]],
    rx: Math.sqrt(l1) * ellipsoid.scaleFactor,
    ry: Math.sqrt(l2) * ellipsoid.scaleFactor,
    angleDeg: (angleRad * 180) / Math.PI,
  };
}
