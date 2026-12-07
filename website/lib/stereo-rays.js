import * as T from "three";
export function stereoRays() {
  const group = new T.Group(),
    beams = {};
  for (const [id, color] of Object.entries({
    garden: 0x95fcf2,
    patio: 0xffc262,
  })) {
    const material = new T.MeshBasicMaterial({ color, toneMapped: false });
    const tube = new T.Mesh(
      new T.CylinderGeometry(0.018, 0.018, 1, 10),
      material,
    );
    const lens = new T.Mesh(new T.SphereGeometry(0.1, 16, 12), material);
    group.add(tube, lens);
    beams[id] = { tube, lens };
  }
  const v = (a) => new T.Vector3(...a);
  const marker = new T.Mesh(
    new T.SphereGeometry(0.162, 18, 12),
    new T.MeshBasicMaterial({
      color: 0xf6fff4,
      wireframe: true,
      toneMapped: false,
    }),
  );
  group.add(marker);

  // Native 3D pixel-noise covariance ellipsoid (hidden automatically when estimate is absent).
  const ellipsoidGroup = new T.Group();
  const ellipsoidShell = new T.Mesh(
    new T.SphereGeometry(1, 28, 20),
    new T.MeshBasicMaterial({
      color: 0xffb454,
      transparent: true,
      opacity: 0.28,
      depthWrite: false,
      toneMapped: false,
    }),
  );
  const ellipsoidWire = new T.Mesh(
    new T.SphereGeometry(1, 16, 12),
    new T.MeshBasicMaterial({
      color: 0xffd28a,
      wireframe: true,
      transparent: true,
      opacity: 0.65,
      toneMapped: false,
    }),
  );
  ellipsoidGroup.add(ellipsoidShell, ellipsoidWire);
  ellipsoidGroup.visible = false;
  group.add(ellipsoidGroup);

  return {
    group,
    update(solution) {
      group.visible = Boolean(solution);
      if (!solution) return;
      for (const { tube, lens } of Object.values(beams))
        tube.visible = lens.visible = false;
      for (const [i, ray] of solution.rays.entries()) {
        const { tube, lens } = beams[ray.id],
          origin = v(ray.origin),
          direction = v(ray.direction);
        const target = solution.ends
          ? v(solution.ends[i])
          : origin.clone().addScaledVector(direction, 8);
        const offset = target.sub(origin);
        lens.position.copy(origin);
        lens.visible = tube.visible = true;
        tube.position.copy(origin).addScaledVector(offset, 0.5);
        tube.scale.y = offset.length();
        tube.quaternion.setFromUnitVectors(
          new T.Vector3(0, 1, 0),
          offset.normalize(),
        );
      }
      marker.visible = solution.status === "fit";
      if (marker.visible) marker.position.copy(v(solution.point));

      const cov = solution.ellipsoid;
      const showEllipsoid = Boolean(solution.status === "fit" && cov?.visible);
      ellipsoidGroup.visible = showEllipsoid;
      if (showEllipsoid) {
        ellipsoidGroup.position.copy(v(cov.positionYUp));
        const basis = new T.Matrix4().makeBasis(
          v(cov.axesYUp[0]),
          v(cov.axesYUp[1]),
          v(cov.axesYUp[2]),
        );
        ellipsoidGroup.quaternion.setFromRotationMatrix(basis);
        const [sx, sy, sz] = cov.displayedSemiAxesMetres;
        ellipsoidGroup.scale.set(
          Math.max(1e-4, sx),
          Math.max(1e-4, sy),
          Math.max(1e-4, sz),
        );
      }
    },
  };
}
