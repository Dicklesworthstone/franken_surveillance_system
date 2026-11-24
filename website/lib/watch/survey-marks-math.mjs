// Pure geometric math for the Juniper House survey-marks calibration exhibit.
// Shared identically between Node verification tests and the browser UI.
//
// Coordinate systems:
//   - Plan ground coordinates: (x, z) in metres, +x east, +z south toward street, height y up.
//   - Native FSS / Blender Z-up twin coordinates: (X, Y, Z) = (planX, -planZ, height).
//   - Native FSS / CV camera coordinates: +x right, +y down, +z forward along optical axis.

export const WORLD_FRAME = "RH_Z_UP";
export const GROUND_Z = 0;

/** Convert Juniper House plan (x, z, height) to native Z-up world [X, Y, Z]. */
export function planToWorldZUp(planX, planZ, height = 0) {
  return [Number(planX), -Number(planZ), Number(height)];
}

/** Convert native Z-up world [X, Y, Z] to Juniper House plan { x, z, height }. */
export function worldZUpToPlan(xyz) {
  return {
    x: Number(xyz[0]),
    z: -Number(xyz[1]),
    height: Number(xyz[2]),
  };
}

function mat3MulVec3(m, v) {
  return [
    m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
    m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
    m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
  ];
}

function mat3TMulVec3(m, v) {
  return [
    m[0][0] * v[0] + m[1][0] * v[1] + m[2][0] * v[2],
    m[0][1] * v[0] + m[1][1] * v[1] + m[2][1] * v[2],
    m[0][2] * v[0] + m[1][2] * v[1] + m[2][2] * v[2],
  ];
}

function dot3(a, b) {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

function norm3(v) {
  return Math.hypot(v[0], v[1], v[2]);
}

function sub3(a, b) {
  return [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
}

/** Camera optical center C = -R^T t in native Z-up world coordinates. */
export function cameraCenterWorld(camera) {
  const rt = mat3TMulVec3(camera.rotation_world_to_camera, camera.translation_world_to_camera);
  return [-rt[0], -rt[1], -rt[2]];
}

/** Project a native Z-up world 3D point into camera pixel coordinates (u, v). */
export function projectWorldToPixel(camera, xyz) {
  const [fx, fy, cx, cy] = camera.intrinsics_fx_fy_cx_cy;
  const r = camera.rotation_world_to_camera;
  const t = camera.translation_world_to_camera;
  const rp = mat3MulVec3(r, xyz);
  const xc = rp[0] + t[0];
  const yc = rp[1] + t[1];
  const zc = rp[2] + t[2];
  if (zc <= 1e-9) {
    throw new Error(`Point lies behind camera ${camera.camera ?? ""}: z=${zc}`);
  }
  return {
    u: fx * (xc / zc) + cx,
    v: fy * (yc / zc) + cy,
    depth: zc,
  };
}

/** Back-project pixel (u, v) to a unit world ray and intersect horizontal ground plane Z = groundZ. */
export function backprojectPixelToGround(camera, u, v, groundZ = GROUND_Z) {
  const [fx, fy, cx, cy] = camera.intrinsics_fx_fy_cx_cy;
  const dCam = [(u - cx) / fx, (v - cy) / fy, 1.0];
  const dWorldRaw = mat3TMulVec3(camera.rotation_world_to_camera, dCam);
  const dLen = norm3(dWorldRaw);
  const rayDirWorld = [dWorldRaw[0] / dLen, dWorldRaw[1] / dLen, dWorldRaw[2] / dLen];
  const centerWorld = cameraCenterWorld(camera);
  if (Math.abs(rayDirWorld[2]) < 1e-9) {
    throw new Error(`Ray from camera ${camera.camera ?? ""} is parallel to ground plane`);
  }
  const lambda = (groundZ - centerWorld[2]) / rayDirWorld[2];
  if (lambda <= 0) {
    throw new Error(`Ray from camera ${camera.camera ?? ""} points away from ground plane`);
  }
  const pointWorld = [
    centerWorld[0] + lambda * rayDirWorld[0],
    centerWorld[1] + lambda * rayDirWorld[1],
    groundZ,
  ];
  return {
    centerWorld,
    rayDirWorld,
    pointWorld,
    plan: worldZUpToPlan(pointWorld),
    slantDistanceM: lambda,
  };
}

/** Exact closest-approach midpoint and ray separation between two 3D camera rays. */
export function triangulateTwoRays(c1, d1, c2, d2) {
  const w0 = sub3(c1, c2);
  const a = dot3(d1, d1);
  const b = dot3(d1, d2);
  const c = dot3(d2, d2);
  const d = dot3(d1, w0);
  const e = dot3(d2, w0);
  const denom = a * c - b * b;
  if (denom <= 1e-12) {
    throw new Error("Rays are parallel and cannot be triangulated");
  }
  const s = (b * e - c * d) / denom;
  const t = (a * e - b * d) / denom;
  const p1 = [c1[0] + s * d1[0], c1[1] + s * d1[1], c1[2] + s * d1[2]];
  const p2 = [c2[0] + t * d2[0], c2[1] + t * d2[1], c2[2] + t * d2[2]];
  const midpointWorld = [
    0.5 * (p1[0] + p2[0]),
    0.5 * (p1[1] + p2[1]),
    0.5 * (p1[2] + p2[2]),
  ];
  const raySeparationM = norm3(sub3(p1, p2));
  const cosAngle = Math.max(-1, Math.min(1, dot3(d1, d2) / (norm3(d1) * norm3(d2))));
  const rayAngleDeg = (Math.acos(cosAngle) * 180) / Math.PI;
  return {
    midpointWorld,
    plan: worldZUpToPlan(midpointWorld),
    raySeparationM,
    rayAngleDeg,
  };
}

/**
 * Project one authored ground survey mark from both views onto the metric twin
 * under a retained calibration generation, and compute all residuals vs reference.
 */
export function evaluateMarkUnderGeneration(mark, camerasById) {
  const porch = camerasById.porch;
  const entry = camerasById.entry;
  if (!porch || !entry) {
    throw new Error("Calibration generation must include both porch and entry cameras");
  }

  const refPlan = mark.referencePlan;
  const refWorld = planToWorldZUp(refPlan.x, refPlan.z, 0);

  const porchHit = backprojectPixelToGround(porch, mark.pixels.porch.u, mark.pixels.porch.v, GROUND_Z);
  const entryHit = backprojectPixelToGround(entry, mark.pixels.entry.u, mark.pixels.entry.v, GROUND_Z);

  const twoViewPlan = {
    x: 0.5 * (porchHit.plan.x + entryHit.plan.x),
    z: 0.5 * (porchHit.plan.z + entryHit.plan.z),
  };

  const tri = triangulateTwoRays(
    porchHit.centerWorld,
    porchHit.rayDirWorld,
    entryHit.centerWorld,
    entryHit.rayDirWorld,
  );

  const porchReproj = projectWorldToPixel(porch, refWorld);
  const entryReproj = projectWorldToPixel(entry, refWorld);

  const deltaPlan = (p) => {
    const dx = p.x - refPlan.x;
    const dz = p.z - refPlan.z;
    return {
      x: p.x,
      z: p.z,
      dxM: dx,
      dzM: dz,
      residualM: Math.hypot(dx, dz),
    };
  };

  const deltaPx = (reproj, obs) => {
    const du = reproj.u - obs.u;
    const dv = reproj.v - obs.v;
    return {
      u: reproj.u,
      v: reproj.v,
      duPx: du,
      dvPx: dv,
      residualPx: Math.hypot(du, dv),
    };
  };

  return {
    porchGround: deltaPlan(porchHit.plan),
    entryGround: deltaPlan(entryHit.plan),
    twoViewGround: deltaPlan(twoViewPlan),
    triangulation3D: {
      ...deltaPlan(tri.plan),
      heightM: tri.plan.height,
      raySeparationM: tri.raySeparationM,
      rayAngleDeg: tri.rayAngleDeg,
    },
    reprojection: {
      porch: deltaPx(porchReproj, mark.pixels.porch),
      entry: deltaPx(entryReproj, mark.pixels.entry),
    },
  };
}

/** Map metric plan (x, z, height) onto twin image normalised (u, v) and pixel (px, py). */
export function mapPlanToTwinUV(twinView, x, z, height = 0) {
  const [a, b, c, d, e, f] = twinView.affine;
  const [hx, hy] = twinView.per_metre_height ?? [0, 0];
  const u = a * x + b * z + c + hx * height;
  const v = d * x + e * z + f + hy * height;
  return {
    u,
    v,
    px: u * twinView.width,
    py: v * twinView.height,
  };
}

/** Compute an SVG viewBox in twin image pixel coordinates for a metric plan window. */
export function computeTwinViewBox(twinView, bounds) {
  const p0 = mapPlanToTwinUV(twinView, bounds.minX, bounds.minZ, 0);
  const p1 = mapPlanToTwinUV(twinView, bounds.maxX, bounds.maxZ, 0);
  const x = Math.min(p0.px, p1.px);
  const y = Math.min(p0.py, p1.py);
  const width = Math.abs(p1.px - p0.px);
  const height = Math.abs(p1.py - p0.py);
  const pxPerMetreX = Math.abs(twinView.affine[0]) * twinView.width;
  const pxPerMetreZ = Math.abs(twinView.affine[4]) * twinView.height;
  return { x, y, width, height, pxPerMetreX, pxPerMetreZ };
}
