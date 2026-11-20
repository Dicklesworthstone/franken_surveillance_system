// Plan frame: metres, +x east, +y up, +z south toward the street.

const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const cross = (a, b) => [
  a[1] * b[2] - a[2] * b[1],
  a[2] * b[0] - a[0] * b[2],
  a[0] * b[1] - a[1] * b[0],
];
const unit = (a) => {
  const n = Math.hypot(a[0], a[1], a[2]) || 1;
  return [a[0] / n, a[1] / n, a[2] / n];
};

/** Basis and half-angle tangents of a rectilinear lens. */
export function lens(camera) {
  const forward = unit(sub(camera.lookAt, camera.position));
  const right = unit(cross(forward, [0, 1, 0]));
  const up = cross(right, forward);
  const tanV = Math.tan((camera.vfov * Math.PI) / 360);
  const tanH = tanV * (camera.width / camera.height);
  return { origin: camera.position, forward, right, up, tanH, tanV };
}

/** Plan point to normalised image coordinates, or null when behind the lens. */
export function project(l, point) {
  const d = sub(point, l.origin);
  const depth = dot(d, l.forward);
  if (depth < 0.2) return null;
  return [
    (dot(d, l.right) / (depth * l.tanH) + 1) / 2,
    (1 - dot(d, l.up) / (depth * l.tanV)) / 2,
    depth,
  ];
}

/** Image point to the ground plane (y = 0), or null when the ray misses it. */
export function toGround(l, u, v) {
  const a = (2 * u - 1) * l.tanH;
  const b = (1 - 2 * v) * l.tanV;
  const ray = [
    l.forward[0] + a * l.right[0] + b * l.up[0],
    l.forward[1] + a * l.right[1] + b * l.up[1],
    l.forward[2] + a * l.right[2] + b * l.up[2],
  ];
  if (ray[1] > -1e-4) return null;
  const k = -l.origin[1] / ray[1];
  return [l.origin[0] + k * ray[0], l.origin[2] + k * ray[2], k];
}

/** Ground area a lens can see, clipped to a range in metres. */
export function footprint(l, range = 30, steps = 10) {
  const edge = [];
  const push = (u, v) => {
    let hit = toGround(l, u, v);
    if (!hit || hit[2] > range) {
      // Above the horizon or too far: walk along the ray's bearing to the range limit.
      const a = (2 * u - 1) * l.tanH;
      const x = l.forward[0] + a * l.right[0];
      const z = l.forward[2] + a * l.right[2];
      const n = Math.hypot(x, z) || 1;
      hit = [l.origin[0] + (range * x) / n, l.origin[2] + (range * z) / n];
    }
    edge.push([hit[0], hit[1]]);
  };
  for (let i = 0; i <= steps; i++) push(i / steps, 1);
  for (let i = steps; i >= 0; i--) push(i / steps, 0.02);
  return edge;
}

/**
 * One camera's information about a ground position, as a 2x2 matrix.
 *
 * A box in an image fixes the bearing to a person well and the range poorly.
 * `pixel` is the standard deviation of the foot point in normalised image
 * units. Cross-range uncertainty grows linearly with distance; along-range
 * uncertainty grows with distance squared over lens height, which is why a
 * low, distant camera says little about how far away someone is.
 */
export function information(l, ground, pixel = 0.012) {
  const dx = ground[0] - l.origin[0];
  const dz = ground[1] - l.origin[2];
  const flat = Math.hypot(dx, dz) || 1e-3;
  const slant = Math.hypot(flat, l.origin[1]);
  const across = pixel * 2 * l.tanH * slant;
  const along = (pixel * 2 * l.tanV * slant * slant) / Math.max(l.origin[1], 0.3);
  const c = dx / flat;
  const s = dz / flat;
  const ia = 1 / (along * along);
  const ic = 1 / (across * across);
  // Rotate diag(ia, ic) from the bearing frame into plan axes.
  return [
    ia * c * c + ic * s * s,
    (ia - ic) * c * s,
    ia * s * s + ic * c * c,
  ];
}

/** Sum of information matrices to a one-sigma ellipse: semi-axes and angle. */
export function ellipse(infos) {
  let a = 0;
  let b = 0;
  let d = 0;
  for (const m of infos) {
    a += m[0];
    b += m[1];
    d += m[2];
  }
  const det = a * d - b * b;
  if (det <= 0) return null;
  const cxx = d / det;
  const cxz = -b / det;
  const czz = a / det;
  const mean = (cxx + czz) / 2;
  const diff = Math.hypot((cxx - czz) / 2, cxz);
  return {
    major: Math.sqrt(mean + diff),
    minor: Math.sqrt(Math.max(mean - diff, 0)),
    angle: (0.5 * Math.atan2(2 * cxz, cxx - czz) * 180) / Math.PI,
  };
}
